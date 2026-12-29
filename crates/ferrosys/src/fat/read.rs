//! The reader: parse a FAT volume back into a geometry, a directory tree, and file
//! contents.
//!
//! It reads volumes other tools wrote, not only the ones this crate writes. All three types
//! are followed through one implementation, because the only differences are the width of a
//! table entry and where the root directory sits; long names are reassembled from the
//! entries that carry them and tied to their short entry by checksum; and the type is
//! derived from the volume's own geometry rather than read out of the type string, which is
//! documentation that no conformant driver looks at.
//!
//! One shape the format permits is outside what this reads: a volume with more than two
//! allocation tables. The count is refused in the geometry, below the policy threshold, so
//! it is refused under [`ReadPolicy::Lenient`] as well as under `Strict` — see
//! [`GeometryError::FatCountUnsupported`](crate::fat::GeometryError::FatCountUnsupported).
//! `fsck.fat` refuses the same volume, so this is where the ecosystem sits rather than a
//! narrowness of this crate's own.
//!
//! # Robustness and strictness
//!
//! Two properties are kept apart. *Robustness* is always on: every on-disk field is
//! bounds-checked and every fallible step returns a [`ReadError`] rather than panicking or
//! reading out of range, on any input — including one built to break it.
//!
//! *Conformance strictness* is a policy: a threshold over the [`Severity`] of the
//! [`Anomaly`] a deviation carries. [`ReadPolicy::Strict`], the default, is fatal at any
//! deviation a FAT volume this crate writes would not carry, so a strict read either yields
//! the filesystem the image describes or names the deviation that stopped it. A state a
//! driver leaves behind is the exception: a volume left dirty, or a recorded failure of the
//! medium, is reported at [`Severity::Cosmetic`] and a strict read goes on.
//!
//! **A strict read accepts every volume this crate's own writer produces, and every state a
//! conformant driver can leave behind.** The first half is the line the severities are drawn
//! against, and it is what makes the two halves of the family one thing rather than two: a format followed by a strict open is a round trip at every input
//! the writer accepts — every geometry a
//! [`PlanRequest`](crate::fat::PlanRequest) reaches and every value a
//! [`FormatOptions`](crate::fat::FormatOptions) carries alike, since a field the writer
//! accepts and this refuses breaks the round trip as surely as a misplaced cluster would.
//! It holds for the deliberately non-conformant geometries too: an undersized FAT32 is
//! something this crate emits on request, and so is read as the FAT32 it is laid out as.
//!
//! The line runs both ways. Where a value has a set the format defines and this reader
//! enforces it — the media descriptor is the one such field — the writer refuses what falls
//! outside it, rather than emitting a volume neither end would read back.
//!
//! [`ReadPolicy::Lenient`] moves that threshold above every severity, so nothing is fatal. A
//! whole-volume [`scan`](Reader::scan) checks the parameter block, every copy of the file
//! allocation table against the first, the information sector, every directory entry, and
//! every cluster chain — including the clusters that are allocated and reached by nothing —
//! collecting each deviation as an [`Anomaly`] into a [`ScanReport`] instead of stopping at
//! the first. The report projects to JSON, SARIF, or a human table, and
//! [`ScanReport::has_fatal`] applies a policy's threshold back to what the scan found.
//!
//! # What a FAT volume does not tell you
//!
//! There is no owner, no permission bits, no second name for a file, and no field for the
//! code page an eleven-byte short name is written in. The first three are filled from the
//! caller's [`Synthesis`] on the extraction surface and named there; the fourth is
//! [`ShortNameCharset`], which defaults to interpreting nothing.
//!
//! The handle opens over any [`Read`] + [`Seek`] source at an arbitrary byte offset, so it
//! reads a volume inside a partitioned disk image as readily as a bare one.

use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::rc::Rc;

use crate::bad_ranges::{BadRange, Listed};
use crate::bytes::get_u32;
use crate::clock::WriterClock;
use crate::cluster_set::{ChainPlace, ClusterSet};
use crate::fidelity::Synthesis;
use crate::finding::{Family, Finding, Findings, PassedDeviations, Severity};
use crate::held_names::{AS_STORED, HeldNames, Key, Names};
use crate::io::{Bounded, offset_of, read_exact_at};
use crate::part::TreePart;
use crate::path::{is_hostile_component, is_reserved_name_char, read_alike};
use crate::policy::MAX_PATH;
use crate::policy::{Limits, ReadPolicy};
use crate::time::{ClockDoubt, DosTimestamp, Timestamp};
use crate::tree::{Attributes, Bound, Child, FsTree, NodeKind, TreeEntry, TreeError, Usage};

use super::charset::ShortNameCharset;
use super::geometry::{
    FatLayout, FatType, MAX_BYTES_PER_CLUSTER, MAX_CLUSTERS_FAT12, MIN_CLUSTERS_FAT16,
    layout_from_boot,
};
use super::model::{MAX_DIRECTORY_BYTES, MAX_DIRECTORY_ENTRIES};
use super::ondisk::{
    Attributes as DirAttributes, BootSector, BootSectorTail, DIR_ENTRY_SIZE, DirEntry,
    FSINFO_TRAIL_SIGNATURE, FsInfo, LFN_CHARS_PER_ENTRY, LFN_LAST_ENTRY, LFN_MAX_ENTRIES,
    LFN_PADDING, LfnEntry, NAME_DELETED, NAME_END, NAME_LEADING_E5, ParseError, VOLUME_DIRTY,
};
use super::table;

mod copies;
mod deleted;
use copies::{ListedEntries, entry_among, table_batch_entries, table_batch_sectors};
pub use deleted::Deleted;

/// The subsystem a deviation was found in.
///
/// A FAT volume has six, and they are not ext's: there is no superblock, no group
/// descriptor, and no extent tree, and a family's own words for its own parts are the whole
/// reason a category stays with its family rather than hoisting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Category {
    /// The boot sector and its BIOS parameter block, or the backup copy of it.
    BootSector,
    /// The FAT32 information sector, or its backup.
    InfoSector,
    /// A copy of the file allocation table, or the allocation it records.
    AllocationTable,
    /// A directory, its entries, or the long names they carry.
    Directory,
    /// The source the filesystem is read from, rather than the filesystem: a read the
    /// source failed for a reason other than ending. A scan holds these apart from its
    /// findings, as [`source_failures`](crate::ScanReport::source_failures).
    Source,
    /// The data area, the clusters files and directories are stored in, where a deviation is
    /// one of the area itself rather than of what a cluster of it holds: the source ending
    /// inside it.
    DataArea,
}

impl Category {
    /// The lowercase name of this subsystem, for a rendered report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::BootSector => "boot sector",
            Category::InfoSector => "information sector",
            Category::AllocationTable => "allocation table",
            Category::Directory => "directory",
            Category::DataArea => "data area",
            Category::Source => "source",
        }
    }
}

crate::naming::serialize_as_name!(Category);

/// Where in the volume a deviation sits. Every field is optional: a deviation carries only
/// the coordinates that locate it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Location {
    /// Sector number within the volume, when the deviation is sector-addressed. This is
    /// what becomes the byte offset a [`Finding`] carries.
    pub sector: Option<u32>,
    /// Cluster number, when the deviation is cluster-addressed.
    pub cluster: Option<u32>,
    /// Index of a directory entry within its directory, counting 32-byte slots from zero.
    pub entry: Option<u32>,
}

impl Location {
    /// This location with any coordinate `other` carries that this one does not.
    ///
    /// A deviation knows where it is in its own terms — a table entry knows its cluster —
    /// and the walk that met it knows the rest. Merging rather than replacing is what keeps
    /// the more specific of the two.
    fn or(self, other: Self) -> Self {
        Self {
            sector: self.sector.or(other.sector),
            cluster: self.cluster.or(other.cluster),
            entry: self.entry.or(other.entry),
        }
    }
}

/// A typed deviation from what this crate would emit, carrying its severity, the subsystem
/// it was found in, where it sits, and a human description.
///
/// This is FAT's structured value, and it stays FAT's: the subsystem is a [`Category`]
/// rather than a word, and the place is a cluster and a sector rather than a byte offset,
/// because those are what a consumer reasoning about a FAT volume acts on.
///
/// Rendering goes through [`to_finding`](Self::to_finding), which projects into the crate's
/// [`Finding`] — the frame every family shares and every renderer consumes.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Anomaly {
    /// How serious the deviation is.
    pub severity: Severity,
    /// The subsystem it was found in.
    pub category: Category,
    /// Where it sits in the volume.
    pub location: Location,
    /// A human-readable description.
    pub detail: String,
}

impl crate::Deviation for Anomaly {
    fn severity(&self) -> Severity {
        self.severity
    }

    fn is_source_failure(&self) -> bool {
        self.category == Category::Source
    }

    /// The sector size is the addressing unit a FAT location is stated in.
    fn to_finding(&self, unit: u32) -> Finding {
        Anomaly::to_finding(self, unit)
    }
}

impl Anomaly {
    /// Project this anomaly into the crate's family-agnostic [`Finding`], resolving a
    /// sector-addressed location to the byte offset that sector sits at under
    /// `bytes_per_sector`.
    ///
    /// The coordinates carry FAT's own words, outermost first — `cluster`, then `sector`,
    /// then `entry` — which is the order a person reads a location in. A cluster number is
    /// not converted to an offset, because where it sits depends on the layout rather than
    /// on the number alone, so an anomaly located only by one carries no offset.
    #[must_use]
    pub fn to_finding(&self, bytes_per_sector: u32) -> Finding {
        // Destructured exhaustively on purpose: a field added to `Anomaly` is a compile
        // error here, which forces a decision about what the projection carries rather than
        // letting a new fact about a finding go silently unreported.
        let Self {
            severity,
            category,
            location,
            detail,
        } = self;
        let Location {
            sector,
            cluster,
            entry,
        } = *location;

        crate::finding::project(
            *severity,
            Family::Fat,
            category.as_str(),
            &[
                ("cluster", cluster.map(u64::from)),
                ("sector", sector.map(u64::from)),
                ("entry", entry.map(u64::from)),
            ],
            // The sector is what addresses bytes. A cluster number does not: where it sits
            // depends on the layout rather than on the number alone.
            sector.map(u64::from),
            bytes_per_sector,
            detail,
        )
    }
}

/// A failure reading a FAT volume.
///
/// The variants divide into three kinds. A few are the source's rather than the image's
/// ([`Io`](Self::Io)) or a caller's bound being reached
/// ([`FileTooLarge`](Self::FileTooLarge), [`WalkTooLarge`](Self::WalkTooLarge)). Most are
/// deviations from what a FAT volume this crate writes carries, each of which projects to a
/// typed [`Anomaly`] through [`anomaly`](Self::anomaly) — so the same fault is an error
/// under [`ReadPolicy::Strict`] and a collected finding under a scan, described the same way
/// either time. The rest are a caller asking for something that is not there.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The underlying source could not be read or sought.
    /// Carried as [`TreeError::Io`] describes, which is where the rule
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
    /// An on-disk structure could not be recovered from its bytes.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The BIOS parameter block does not describe a FAT volume: a field holds a value no
    /// FAT volume carries, or the fields do not agree with each other.
    ///
    /// This is what detection answers "not ours" to. The reader names the field instead,
    /// because a caller who reached the reader has already been told the image is a FAT
    /// volume and needs to know why it is not readable as one.
    #[error("{field} = {value} is not a value a FAT volume's parameter block carries")]
    #[non_exhaustive]
    BadBootSector {
        /// The parameter block field, in the format's own spelling.
        field: &'static str,
        /// That field's value, or the number derived from it that failed.
        value: u64,
    },
    /// The volume's cluster count is one of the two just above the count that divides FAT12
    /// from FAT16, which the specification asks a formatter to keep clear of.
    ///
    /// It is read as FAT16, as the specification has it and as the Linux kernel, `fsck.fat`
    /// and mtools read it (observed). A driver whose own threshold is a little higher takes it
    /// as FAT12 and follows its chains through entries of the wrong width. This crate's planner
    /// steps down out of the band.
    #[error(
        "a count of {clusters} clusters is a FAT16 too near the count that divides it from \
         FAT12, and some drivers may read its table as FAT12"
    )]
    #[non_exhaustive]
    AmbiguousClusterCount {
        /// The volume's cluster count.
        clusters: u32,
    },
    /// The volume's cluster is larger than 32 KiB, which the format's own guidance says a
    /// cluster should never be (documented).
    ///
    /// More than one widely deployed driver holds a cluster's byte count in sixteen bits, so
    /// a volume like this is one some drivers misread. It reads here, and this crate's writer
    /// does not create one; the remark is that the volume is outside what the guidance covers.
    #[error(
        "the volume's clusters are {bytes} bytes, past the 32768 the format advises a cluster \
         never exceed"
    )]
    #[non_exhaustive]
    LargeCluster {
        /// Bytes per cluster.
        bytes: u32,
    },
    /// A directory's entry records a length, where the format records none for a directory
    /// (documented): its length is its chain.
    ///
    /// No driver reads the field for a directory, so the directory reads whole; the pinned
    /// `fsck.fat` clears it (observed).
    #[error(
        "the directory at entry {index} records a length of {size} bytes, where a directory records none"
    )]
    #[non_exhaustive]
    DirectoryWithSize {
        /// The entry's index within its directory.
        index: u32,
        /// The length the entry records.
        size: u32,
    },
    /// An entry carries the volume-label attribute and the directory attribute together, and
    /// is neither a label nor a directory.
    ///
    /// A label is an entry carrying the volume-label attribute and neither the long-name
    /// combination nor the directory attribute — the one definition this reader holds both
    /// `volume_label` and a directory read to. Such an entry is not a name in the tree, as no
    /// entry carrying the volume-label attribute is; the pinned `fsck.fat` reads it as a
    /// directory and `mlabel` as no label (observed).
    #[error(
        "entry {index} carries the volume-label and directory attributes together, which is \
         neither a label nor a directory"
    )]
    #[non_exhaustive]
    LabelWithDirectoryAttribute {
        /// The entry's index within its directory.
        index: u32,
    },
    /// The root directory holds a second volume label, where the format defines one.
    ///
    /// The first is the label, as every driver and `fatlabel` read it, and the second is a
    /// record nothing reads. The pinned `fsck.fat` accepts it and `mlabel` reads the first
    /// (observed).
    #[error("entry {index} is a second volume label, and the first is the volume's")]
    #[non_exhaustive]
    SecondVolumeLabel {
        /// The entry's index within the root directory.
        index: u32,
    },
    /// The root's volume label entry begins with a space, which a name field's first byte may
    /// not be (documented). The pinned `fsck.fat` removes such a label (observed). Its padding
    /// is not a label, so [`Reader::volume_label`] reads a field of nothing but spaces as no
    /// label at all.
    #[error("entry {index} is a volume label beginning with a space")]
    #[non_exhaustive]
    LabelBeginsWithSpace {
        /// The entry's index within the root directory.
        index: u32,
    },
    /// The root's volume label entry holds a byte no label may contain: a control code, or one
    /// of the characters a short name's field reserves (documented). The pinned `fsck.fat`
    /// removes such a label (observed), and this crate's writer refuses one. The label is
    /// still handed back as it is stored.
    #[error("the volume label at entry {index} carries byte {byte:#04x}, which no label may")]
    #[non_exhaustive]
    LabelForbiddenByte {
        /// The entry's index within the root directory.
        index: u32,
        /// The first such byte.
        byte: u8,
    },
    /// The root's volume label entry records a first cluster or a length, where a label has no
    /// storage (documented). Nothing reads either. The pinned `fsck.fat` takes both for a
    /// file's and repairs them (observed).
    #[error("entry {index} is a volume label and records a first cluster or a length")]
    #[non_exhaustive]
    LabelWithStorage {
        /// The entry's index within the root directory.
        index: u32,
    },
    /// A run of long-name entries stands in front of a volume label entry.
    ///
    /// The format hangs a long name off a file's or a directory's entry alone, and a label is
    /// not a name in the tree, so the run's slots are storage no name is read from. The label
    /// reads as it would without them. The pinned `mlabel` writes one in front of an ordinary
    /// label, and the pinned `fsck.fat` accepts it (observed).
    #[error("the long-name entries ending at entry {index} stand in front of a volume label")]
    #[non_exhaustive]
    LongNameBeforeLabel {
        /// The label's index within its directory.
        index: u32,
    },
    /// The boot sector's copy of the volume label is not the label the root directory holds.
    ///
    /// The root's entry is the label, and a driver renaming the volume writes there alone, so
    /// the copy is a second record nothing keeps in step
    /// ([`Reader::volume_label`]). The pinned `fsck.fat` copies the one over the other
    /// (observed).
    #[error("the boot sector's volume label is not the one the root directory holds")]
    LabelCopyDiffers,
    /// The information sector's free-cluster count names more clusters than the volume has.
    ///
    /// The count is a hint and may be stale, but a value past the clusters is not a stale
    /// count — it is one no driver kept. The pinned `fsck.fat` replaces it (observed).
    #[error("the free-cluster hint is {stated}, more clusters than this volume's {clusters}")]
    #[non_exhaustive]
    FreeCountOutOfRange {
        /// The count the information sector records.
        stated: u32,
        /// Clusters the volume has.
        clusters: u32,
    },
    /// The information sector's free-cluster count is not how many clusters the table marks
    /// free.
    ///
    /// The format calls the count the last known one, not necessarily correct (documented),
    /// so a stale one is a number nobody was obliged to update — a remark, and not a fault.
    #[error("the free-cluster hint is {stated} and the table marks {counted} clusters free")]
    #[non_exhaustive]
    FreeCountStale {
        /// The count the information sector records.
        stated: u32,
        /// The clusters the table marks free.
        counted: u32,
    },
    /// An entry sets a bit the format reserves, in a byte nothing reads a name or its contents
    /// from: the type or the first-cluster field of a long-name entry, which are zero in every
    /// one, or a bit of a short entry's case byte past the two that say a part of the name is
    /// lower case (documented).
    ///
    /// The entry reads as it would without them. The pinned `fsck.fat` clears the first two, and
    /// repairs a short name whose case byte has bit 5 set (observed).
    #[error("the {field} of entry {index} holds a value the format reserves")]
    #[non_exhaustive]
    ReservedEntryBits {
        /// The entry's index within its directory.
        index: u32,
        /// Which field.
        field: &'static str,
    },
    /// A long name's slots are not filled as the format fills them: a name shorter than its
    /// entries ends in one zero unit and is padded with `0xFFFF` after it (documented).
    ///
    /// A name with no zero before its padding, or with something other than padding after
    /// its zero, reads all the same: the name ends at the first of the two values, and the
    /// rest is bytes nothing reads. The pinned `fsck.fat` accepts both (observed).
    #[error("the long name ending at entry {index} is not padded the way the format pads one")]
    #[non_exhaustive]
    LongNamePadding {
        /// The entry the run ended at.
        index: u32,
    },
    /// A structure names a cluster the volume does not have.
    #[error("cluster {cluster} is not a cluster this volume has")]
    #[non_exhaustive]
    ClusterOutOfRange {
        /// The cluster named.
        cluster: u32,
    },
    /// An entry's first cluster is not one the volume has.
    ///
    /// The allocation table is whole sectors, so it holds entries past the one for the
    /// volume's last cluster, and what such an entry holds describes no cluster: an entry
    /// naming one has no storage, whatever the table says there. Clusters number from two, so
    /// one is no cluster either, and zero is how an entry says it has none. The pinned
    /// `fsck.fat` truncates the file for both (observed).
    #[error("the entry at {index} begins at cluster {cluster}, which this volume does not have")]
    #[non_exhaustive]
    FirstClusterOutOfRange {
        /// The entry's index within its directory.
        index: u32,
        /// The cluster the entry names.
        cluster: u32,
    },
    /// The volume counts more sectors than its source holds from where it begins: an image
    /// cut short, or a volume longer than the region it was opened in.
    ///
    /// It is [`Severity::Structural`]: the sectors past the source's end are sectors the volume
    /// counts on and does not have. A strict open refuses it. A lenient open goes on past it,
    /// as one of the [`passed_deviations`](crate::FsTree::passed_deviations), and reads every
    /// sector the source does hold as it is; a read that reaches past the end meets
    /// [`SourceEnds`](Self::SourceEnds) there. A scan reports it.
    #[error("the volume counts {sectors} sectors and its source holds {held}")]
    #[non_exhaustive]
    SourceTooShort {
        /// The sectors the parameter block counts.
        sectors: u32,
        /// The whole sectors the source holds from where the volume begins.
        held: u32,
    },
    /// A read reached a sector the volume counts and its source ends before.
    ///
    /// A strict read stops there. A lenient read takes the storage to end at that sector: a
    /// directory holds the entries before it, and a file's bytes from it on are zeros.
    #[error("the source ends before sector {sector}, in {region}")]
    #[non_exhaustive]
    SourceEnds {
        /// The first sector the read needed and the source does not hold.
        sector: u32,
        /// The part of the volume the sector is in.
        region: &'static str,
    },
    /// A structure names a sector past the volume's own sector count.
    #[error("sector {sector} is past the volume's {total_sectors} sectors")]
    #[non_exhaustive]
    SectorOutOfRange {
        /// The first sector the read would have needed.
        sector: u32,
        /// The sectors the volume describes.
        total_sectors: u32,
    },
    /// A long name holds more UTF-16 units than the format defines for one.
    ///
    /// Twenty entries of thirteen units can carry 260, and the format caps a name at 255 —
    /// this crate's own writer refuses a longer one. The name is still read, so the tree
    /// stays enumerable under a lenient read; what could not happen is writing the name
    /// back to a volume of this family.
    #[error(
        "the long name ending at entry {index} holds {units} UTF-16 units, past the format's 255"
    )]
    #[non_exhaustive]
    LongNameTooLong {
        /// The entry the run ended at.
        index: u32,
        /// The units the run holds.
        units: usize,
    },
    /// A chain's table entry holds a value no chain may contain: free, reserved, or the
    /// bad-cluster mark.
    #[error("the table entry for cluster {cluster} is {entry:#x}, which no chain may contain")]
    #[non_exhaustive]
    BadChainEntry {
        /// The cluster whose entry was read.
        cluster: u32,
        /// The value found there.
        entry: u32,
    },
    /// A chain did not end within the clusters the volume has, so it repeats one.
    #[error("the chain from cluster {start} does not end within the volume's {clusters} clusters")]
    #[non_exhaustive]
    ChainTooLong {
        /// The chain's first cluster.
        start: u32,
        /// Clusters the volume has, which bounds any chain in it.
        clusters: u32,
    },
    /// A chain ended before the length the entry that owns it records.
    ///
    /// FAT has no sparse files: a length is a claim about clusters, and a chain that stops
    /// short means the length and the allocation disagree. A strict read refuses the file, and
    /// a lenient one hands back the length the entry records, with zeros where the chain holds
    /// nothing, and says that it did.
    #[error("a chain from cluster {start} ends before byte {read} of the {size} its entry records")]
    #[non_exhaustive]
    ChainTooShort {
        /// The chain's first cluster.
        start: u32,
        /// The length the directory entry records.
        size: u64,
        /// The file byte offset the read required and the chain ends before. A read from
        /// an offset reports the offset it needed, not a walk of the whole chain — the
        /// chain may end earlier still.
        read: u64,
    },
    /// A copy of the file allocation table differs from the first. [`Reader::verify_tables`] and a
    /// scan look for it, and so does the open where the [`BadRanges`](crate::BadRanges) take in an
    /// entry of the first table that the copy is read for.
    ///
    /// FAT carries no checksums, and the mirror is what stands in for one: two copies of an
    /// allocation record that disagree mean at least one of them is wrong and nothing in the
    /// volume says which.
    #[error(
        "file allocation table {copy} holds {other:#x} for cluster {cluster} where table 0 \
         holds {first:#x}"
    )]
    #[non_exhaustive]
    TableMismatch {
        /// Which copy differs, counting from zero.
        copy: u32,
        /// The cluster whose entry differs.
        cluster: u32,
        /// What the first table holds.
        first: u32,
        /// What this copy holds.
        other: u32,
    },
    /// A copy of the file allocation table differs from the first beyond its last entry.
    ///
    /// The bytes past the entry for the last cluster address nothing, so a difference there
    /// misallocates nothing — it is a formatter's padding rather than an allocation record.
    #[error("file allocation table {copy} differs from table 0 in the padding past its last entry")]
    #[non_exhaustive]
    TablePaddingMismatch {
        /// Which copy differs, counting from zero.
        copy: u32,
    },
    /// A reserved entry of the file allocation table does not hold the value the format
    /// defines for it.
    ///
    /// Entry 1's two status bits are not compared here: clearing one is how a driver records
    /// a state, which is [`VolumeDirty`](Self::VolumeDirty) or
    /// [`MediaFailure`](Self::MediaFailure). This is for a value no driver writes.
    #[error("table entry {index} is {found:#x} where the format defines {expected:#x}")]
    #[non_exhaustive]
    BadReservedEntry {
        /// The entry's index: 0 carries the media descriptor, 1 the status bits.
        index: u32,
        /// The value found.
        found: u32,
        /// The value the format defines.
        expected: u32,
    },
    /// No copy of the file allocation table begins with the media entry.
    ///
    /// Entry 0 of a table holds the media descriptor in its low eight bits and has every other
    /// bit set (documented). A copy whose entry 0 has a bit clear above its low four is not a
    /// table, so where no copy has one the parameter block places the tables where none is:
    /// the pinned `fsck.fat` gives up on such a volume (observed). Low bits that differ from the
    /// descriptor are [`BadReservedEntry`](Self::BadReservedEntry), which the checker accepts.
    #[error(
        "no copy of the file allocation table begins with the media entry, and the first holds \
         {found:#x}"
    )]
    #[non_exhaustive]
    MediaEntryMissing {
        /// Entry 0 of the first copy the source holds.
        found: u32,
    },
    /// The volume was not cleanly unmounted: a driver had it mounted and did not put it down.
    ///
    /// A FAT volume records this in either of two places, and either is reported here, once.
    /// The FAT specification defines a clean-shutdown bit in table entry 1 on FAT16 and FAT32,
    /// which a driver clears. A Linux driver sets bit 0 of the boot sector's reserved byte,
    /// [`VolumeInfo::reserved`](super::ondisk::VolumeInfo::reserved), while it has the volume
    /// mounted, and leaves the table alone (observed).
    ///
    /// The volume is well-formed either way — the record is the format working rather than
    /// failing — so it is [`Severity::Cosmetic`] and a strict read is unaffected by it.
    #[error("{}", crate::finding::NOT_CLEANLY_UNMOUNTED)]
    VolumeDirty,
    /// A driver recorded a failure of the medium the volume is on, by clearing the hard-error
    /// bit the FAT specification defines in table entry 1 on FAT16 and FAT32.
    #[error("{}", crate::finding::MEDIUM_FAILURE)]
    MediaFailure,
    /// The backup boot sector is not a copy of sector 0.
    ///
    /// It exists to be used when sector 0 cannot be read, so a copy that has drifted is
    /// worse than none: it would restore a geometry the volume does not have.
    #[error("the backup boot sector at sector {sector} is not a copy of sector 0")]
    #[non_exhaustive]
    BackupBootSectorDiffers {
        /// Where the backup sits.
        sector: u32,
    },
    /// The sector the parameter block points at as the information sector is not one.
    #[error("sector {sector} is named as the information sector and does not hold one")]
    #[non_exhaustive]
    BadInfoSector {
        /// Where the parameter block said to look.
        sector: u32,
    },
    /// A run of long-name entries does not belong to the entry that follows it: the
    /// checksum over the short name does not match.
    ///
    /// This is what stops a driver without long-name support from orphaning a name onto the
    /// wrong file, so a mismatch means the long name describes some file that is no longer
    /// there. The short name is what the entry is then read under.
    #[error(
        "the long name before entry {index} checksums to {found:#04x} and its short name to \
         {expected:#04x}"
    )]
    #[non_exhaustive]
    LongNameChecksum {
        /// The short entry's index within its directory.
        index: u32,
        /// The checksum the long-name entries carry.
        found: u8,
        /// The checksum of the short name they precede.
        expected: u8,
    },
    /// A run of long-name entries is not followed by the short entry it belongs to, or its
    /// ordinals do not run down to one without a gap.
    #[error("the long-name entries ending at entry {index} do not form a complete run")]
    #[non_exhaustive]
    OrphanedLongName {
        /// Where the run ended.
        index: u32,
    },
    /// A long name's code units are not well-formed UTF-16: it carries a surrogate with no
    /// partner, which stands for no character.
    ///
    /// The name is still read, with each such unit replaced by U+FFFD, so a tree carrying
    /// one is still enumerable under a lenient read.
    #[error("the long name at entry {index} is not well-formed UTF-16")]
    #[non_exhaustive]
    IllFormedLongName {
        /// The short entry's index within its directory.
        index: u32,
    },
    /// One of an entry's three times holds a value the encoding does not define.
    ///
    /// A month of zero, a day of 31 in February, a twenty-fifth hour, or a hundredths byte
    /// past 199. A read reports the instant the arithmetic reaches, which is what every driver
    /// does; this is the judgment that says the field was never an instant.
    ///
    /// The creation and access times are the format's optional ones, and a wholly zero field
    /// is how it records that they were not kept — so a zero field is not reported. Nothing
    /// short of the whole field is that record: a date of zero beside a time that is not is a
    /// field that was written and not a field that was skipped.
    #[error("the {field} at entry {index} holds a value the encoding does not define")]
    #[non_exhaustive]
    MalformedTimestamp {
        /// The entry's index within its directory.
        index: u32,
        /// Which of the three times, in the format's own words.
        field: &'static str,
    },
    /// An entry's modification time is wholly zero.
    ///
    /// The format gives every entry the field and defines no date of zero, and a volume
    /// written where no clock ran carries one in every entry: the pinned `fsck.fat` accepts
    /// it (observed). A read hands back the instant the arithmetic reaches, and this remark
    /// says the field was never set. A field holding anything else the calendar lacks is
    /// [`MalformedTimestamp`](Self::MalformedTimestamp).
    #[error("the {field} at entry {index} is zero, which records no time")]
    #[non_exhaustive]
    UnsetTimestamp {
        /// The entry's index within its directory.
        index: u32,
        /// Which of the times, in the format's own words.
        field: &'static str,
    },
    /// A short name carries a byte above ASCII and no code page was named, so what
    /// character it stands for is not something the volume records.
    ///
    /// Name a [`ShortNameCharset`] to interpret it. The name is still read under a lenient
    /// policy, with its bytes exactly as they sit on disk.
    #[error(
        "the short name at entry {index} carries byte {byte:#04x}, above ASCII, and this \
         volume records no code page; name one to interpret it"
    )]
    #[non_exhaustive]
    UninterpretedShortName {
        /// The entry's index within its directory.
        index: u32,
        /// The first byte above ASCII in the name.
        byte: u8,
    },
    /// The volume label in the root carries a byte above ASCII and no code page was named, so
    /// what character it stands for is not something the volume records, as it is not for a
    /// short name ([`UninterpretedShortName`](Self::UninterpretedShortName)).
    #[error(
        "the volume label at entry {index} carries byte {byte:#04x}, above ASCII, and this \
         volume records no code page; name one to interpret it"
    )]
    #[non_exhaustive]
    UninterpretedLabel {
        /// The entry's index within the root directory.
        index: u32,
        /// The first byte above ASCII in the label.
        byte: u8,
    },
    /// An entry's name is one no directory can hold: `.` or `..`, or a name carrying a path
    /// separator or a NUL.
    ///
    /// The first two name a directory rather than something inside it, a separator would
    /// traverse out of the tree, and a NUL would truncate the path a consumer forms from the
    /// name. Neither field a name arrives in rules one out: a long name is UTF-16 and can
    /// encode any of them, and a short name is eleven bytes an image chooses. The format
    /// reserves a wider set in both, which [`ReservedCharacter`](Self::ReservedCharacter)
    /// reports; these four are the ones no directory can hold whatever its format says, and
    /// so the ones never handed back.
    ///
    /// The name itself is not repeated in the message. It is the image's, an image is
    /// untrusted input, and a name built to be one a directory cannot hold is equally free to
    /// carry the control bytes that would rewrite the line it is printed on.
    #[error("the name at entry {index} is one no directory can hold")]
    #[non_exhaustive]
    HostileName {
        /// The entry's index within its directory, counting 32-byte slots from zero.
        index: u32,
    },
    /// An entry's name carries a character the format reserves in it (documented, FAT
    /// specification 1.03).
    ///
    /// A long name may not hold a control code or `" * / : < > ? \ |`, the set this crate's
    /// writer refuses in a name. A short name's field may not hold those, `+ , . ; = [ ]`, or
    /// 0x7F, nor begin with a space; 0x05 in its first byte stands for 0xE5 and is not one.
    /// The writer substitutes an underscore for each in the short names it derives. The name
    /// is still read and, where the policy allows, handed back as it is stored.
    #[error(
        "the {field} name at entry {index} carries {code:#06x}, a character the format \
         reserves in it"
    )]
    #[non_exhaustive]
    ReservedCharacter {
        /// The entry's index within its directory.
        index: u32,
        /// `long` or `short`: which of the entry's names carries it.
        field: &'static str,
        /// The character: a UTF-16 code point in a long name, a byte in a short one.
        code: u32,
    },
    /// Two entries of one directory carry names no driver tells apart: equal once their case
    /// is folded, whether long names, short names, or one entry's long name and another's
    /// short name — every driver matches a lookup against both.
    ///
    /// A lookup reaches the first of the two, and the second cannot be reached by its own
    /// name. This crate's writer refuses such a pair; a driver creating a file looks the name
    /// up first and cannot write one.
    #[error(
        "entry {index} carries a name entry {first} carries too, once case is folded, so a \
         lookup reaches only the first"
    )]
    #[non_exhaustive]
    IndistinguishableNames {
        /// The entry's index within its directory.
        index: u32,
        /// The index of the earlier entry it cannot be told from.
        first: u32,
    },
    /// Two entries of one directory carry names that read as one text, where a name of the two
    /// is not well-formed UTF-16 and reads with a replacement character for what pairs with
    /// nothing.
    ///
    /// The names the volume stores may differ, so the two are not one name
    /// ([`IndistinguishableNames`](Self::IndistinguishableNames)). A path holds the text, so a
    /// walk hands back the first of the two.
    #[error(
        "the names at entries {first} and {index} read as one text once what is not well-formed \
         UTF-16 in them is replaced, so a tree holds only the first"
    )]
    #[non_exhaustive]
    NamesReadAlike {
        /// The second entry's index within its directory.
        index: u32,
        /// The index of the entry whose name it reads as.
        first: u32,
    },
    /// A directory entry names a directory the tree already reaches by another name, or one
    /// of its own ancestors: two entries share the cluster a directory begins at. A FAT
    /// directory has one name, so the volume contradicts itself. A walk never descends into
    /// such a directory twice; a strict read refuses the volume for it, and a lenient one
    /// passes the repeat over.
    #[error(
        "a directory entry names the directory at cluster {cluster}, which the tree reaches \
         by another name as well"
    )]
    #[non_exhaustive]
    RepeatedDirectory {
        /// The first cluster both names lead to.
        cluster: u32,
    },
    /// A directory's chain reaches a cluster another directory's chain holds.
    ///
    /// A cluster is one chain's, so two directories reaching one disagree about whose entries
    /// it holds. A walk reads a directory cluster once: the directory reaching it second ends
    /// at the last cluster it holds alone, which a strict read refuses the volume for and a
    /// lenient one passes over.
    #[error("a directory's chain reaches cluster {cluster}, which another directory's chain holds")]
    #[non_exhaustive]
    CrossLinkedDirectory {
        /// The cluster both chains reach.
        cluster: u32,
    },
    /// The files a walk has reached record more clusters between them than the volume has.
    ///
    /// FAT has no holes and a cluster is one file's, so the lengths a tree's entries record
    /// come to no more than the volume's clusters. A tree recording more names storage two
    /// of its files share or one of them lacks, and a read of every file to its length would
    /// hand out more bytes than the volume holds. A strict read stops at the directory whose
    /// entries pass the count.
    #[error(
        "the entries reached record {clusters} clusters of file between them, and the volume \
         has {limit}"
    )]
    #[non_exhaustive]
    FilesPastVolume {
        /// The clusters the lengths reached so far come to.
        clusters: u64,
        /// The clusters the volume has.
        limit: u32,
    },
    /// An entry records a length and no first cluster.
    ///
    /// FAT has no holes — a file's bytes are its chain — so a length is a claim about clusters
    /// and a first cluster of zero says there are none. An entry making both claims describes
    /// contents no read can reach, and the incoherence surfaces halfway through an extraction
    /// rather than at the entry that carries it.
    #[error("the entry at {index} records {size} bytes and no first cluster")]
    #[non_exhaustive]
    SizeWithoutAllocation {
        /// The entry's index within its directory.
        index: u32,
        /// The length the directory entry records.
        size: u32,
    },
    /// An entry that is not a directory records no length and a first cluster.
    ///
    /// A file's chain holds its length, and an empty file holds no cluster, which its entry
    /// records as a first cluster of zero (documented). An entry making both claims is a file
    /// whose clusters hold nothing it reads, or a directory that has lost its attribute, whose
    /// entries no read then reaches. The pinned `fsck.fat` truncates the chain (observed).
    #[error("the entry at {index} records no length and begins at cluster {cluster}")]
    #[non_exhaustive]
    AllocationWithoutSize {
        /// The entry's index within its directory.
        index: u32,
        /// The cluster the entry names.
        cluster: u32,
    },
    /// An entry carries the directory attribute and no first cluster.
    ///
    /// A subdirectory's storage begins with its `.` and `..` entries, so one that exists
    /// holds a cluster (documented), and only a `..` entry naming the root records zero. An
    /// entry making both claims names a directory that is not there: `fsck.fat` removes it
    /// (observed), and a lenient read lists it as holding nothing.
    #[error("the entry at {index} is a directory and records no first cluster")]
    #[non_exhaustive]
    DirectoryWithoutAllocation {
        /// The entry's index within its directory.
        index: u32,
    },
    /// A subdirectory's `.` or `..` entry is missing or is not the entry the format puts
    /// there, or a dot entry sits where the format puts none.
    ///
    /// The format puts the two in a subdirectory's first two slots, named in the short-name
    /// field, carrying the directory attribute, and nowhere else — the root holds neither
    /// (documented). The pinned `fsck.fat` repairs each departure (observed). A dot entry
    /// anywhere else is still not an entry of the directory: it is passed over, as every dot
    /// entry is, and reported.
    #[error("{detail}")]
    #[non_exhaustive]
    BadDotEntry {
        /// What is wrong with it.
        detail: String,
    },
    /// A subdirectory's `.` or `..` entry names a cluster other than the one the format
    /// requires: the directory's own first cluster for `.`, and its parent's for `..`, or zero
    /// where the parent is the root (documented, on FAT32 as well).
    ///
    /// The entry and the tree it sits in disagree about where a directory is, which is what
    /// a directory moved without its `..` rewritten looks like. The pinned `fsck.fat` repairs
    /// it (observed), the high half of a FAT32 cluster number included.
    #[error(
        "{}the `{name}` entry names cluster {found} where the format requires {expected}",
        if path.is_empty() { String::new() } else { format!("{}: ", crate::escape::printable(path)) }
    )]
    #[non_exhaustive]
    DotEntryTarget {
        /// The directory's path, or empty where the read does not know it.
        path: Vec<u8>,
        /// `.` or `..`.
        name: &'static str,
        /// The cluster the entry names.
        found: u32,
        /// The cluster the format requires it to name.
        expected: u32,
    },
    /// A directory holds entries after the one that marks its end, which no reader will
    /// reach.
    #[error("directory entry {index} follows the end marker and no reader reaches it")]
    #[non_exhaustive]
    EntriesAfterEnd {
        /// The index of the first entry past the marker.
        index: u32,
    },
    /// A directory is larger than the format lets one be.
    ///
    /// The bound is [`MAX_DIRECTORY_BYTES`], on the directory's
    /// own size, so its first slot past the bound is the finding whatever that slot holds. A
    /// driver following the format grows no directory past it, and a directory that has been
    /// grown past it reads whole, as a Linux kernel reads it (observed).
    #[error(
        "the directory reaches entry {index}, past the {limit} bytes the format lets one \
         directory be"
    )]
    #[non_exhaustive]
    DirectoryTooLong {
        /// The index of the first entry past the bound.
        index: u32,
        /// [`MAX_DIRECTORY_BYTES`].
        limit: u64,
    },
    /// A volume label entry sits somewhere other than the root directory, where it is the
    /// one place the format defines for it.
    #[error("a volume label entry sits at entry {index} of a directory that is not the root")]
    #[non_exhaustive]
    MisplacedVolumeLabel {
        /// The entry's index within its directory.
        index: u32,
    },
    /// Clusters are marked allocated in the file allocation table and no chain reaches
    /// them, so the space is spent and holds nothing a reader can find.
    #[error("{count} clusters are allocated and reached by no chain, the first at {first}")]
    #[non_exhaustive]
    LostClusters {
        /// How many.
        count: u32,
        /// The lowest-numbered one.
        first: u32,
    },
    /// A path names nothing in the volume.
    #[error("no such path: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotFound {
        /// The path as given.
        path: Vec<u8>,
    },
    /// A path traverses through something that is not a directory.
    #[error("not a directory: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotADirectory {
        /// The path as given.
        path: Vec<u8>,
    },
    /// A whole-file read would exceed [`Limits::max_file_bytes`].
    #[error("a file of {size} bytes exceeds the {limit}-byte read limit")]
    #[non_exhaustive]
    FileTooLarge {
        /// The length the entry records.
        size: u64,
        /// The limit in force.
        limit: u64,
    },
    /// A walk reached a name whose path is longer than the longest a walk builds, 4,096
    /// bytes, which is Linux's `PATH_MAX`.
    ///
    /// Nothing in either format bounds how deep a tree nests, and a walk's entry cap counts
    /// *names* rather than the bytes their paths occupy — so a caterpillar tree of sixty-five
    /// thousand directories, each holding one entry naming the next, stays under every count
    /// while its paths grow by one component each and cost the walk their sum. A 32 MiB
    /// volume reaches tens of gigabytes of path bytes that way. A walk hands out every name's
    /// whole path, so it holds each to this bound.
    ///
    /// The tree is well-formed, so this is a limit rather than damage: the shared surface
    /// reports it as [`TreeError::LimitExceeded`] with [`Bound::PathBytes`], and a
    /// [`scan`](Reader::scan) reads the tree whole.
    #[error("a walked path is longer than the {limit} bytes a walk builds")]
    #[non_exhaustive]
    PathTooLong {
        /// The longest path a walk builds.
        limit: usize,
    },
    /// A whole-tree walk would gather more names than the bounds allow.
    #[error("the tree holds more than {limit} names")]
    #[non_exhaustive]
    WalkTooLarge {
        /// The bound that applied.
        limit: usize,
    },
    /// Bytes the read was to hand back lie in one of the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with. The list says so and not the
    /// filesystem, so the shared surface reports it as
    /// [`TreeError::BadRange`]. Only a strict read refuses them.
    #[error(transparent)]
    BadRange(#[from] crate::BadRangeRead),
}

crate::io::io_error!(ReadError);

/// The parts of a volume a sector lies in, as [`ReadError::SourceEnds`] names them.
const RESERVED_REGION: &str = "the reserved sectors";
const TABLE_REGION: &str = "the file allocation table";
const ROOT_REGION: &str = "the root directory region";
const DATA_REGION: &str = "the data area";

impl ReadError {
    /// How this failure classifies as a deviation from what this crate emits.
    ///
    /// Every variant answers, so a scan describes a fault exactly as a strict read would
    /// have. A source that failed a read for a reason other than ending is not the image's,
    /// and files under [`Category::Source`], which a scan holds apart from its findings. A
    /// caller's own bound is not the image's either, and classifies as
    /// [`Severity::Structural`] all the same: from a scan's point of view the volume could
    /// not be followed past that point.
    #[must_use]
    pub fn anomaly(&self) -> Anomaly {
        let at = |sector: Option<u32>, cluster: Option<u32>, entry: Option<u32>| Location {
            sector,
            cluster,
            entry,
        };
        let (severity, category, location) = match self {
            ReadError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                ..
            } => (
                Severity::Structural,
                Category::BootSector,
                Location::default(),
            ),
            ReadError::Io { .. } => (Severity::Structural, Category::Source, Location::default()),
            ReadError::BadRange(_) => (
                Severity::Integrity,
                Category::DataArea,
                Location::default(),
            ),
            ReadError::Parse(_) | ReadError::BadBootSector { .. } => (
                Severity::Structural,
                Category::BootSector,
                at(Some(0), None, None),
            ),
            ReadError::SourceTooShort { .. } => (
                Severity::Structural,
                Category::BootSector,
                Location::default(),
            ),
            // Valid, and read the way the specification reads it, and a volume it asks a
            // formatter not to write.
            ReadError::AmbiguousClusterCount { .. } => (
                Severity::Conformance,
                Category::BootSector,
                at(Some(0), None, None),
            ),
            // Readable here and outside what the format's guidance covers, and a second record
            // of the label that no driver keeps in step with the first.
            ReadError::LargeCluster { .. } | ReadError::LabelCopyDiffers => (
                Severity::Cosmetic,
                Category::BootSector,
                at(Some(0), None, None),
            ),
            // A field nothing reads for a directory, and bytes nothing reads after a name.
            ReadError::DirectoryWithSize { index, .. }
            | ReadError::ReservedEntryBits { index, .. }
            | ReadError::LongNamePadding { index } => (
                Severity::Cosmetic,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            ReadError::LabelWithDirectoryAttribute { index }
            | ReadError::SecondVolumeLabel { index }
            | ReadError::LabelForbiddenByte { index, .. }
            | ReadError::LabelWithStorage { index }
            | ReadError::LabelBeginsWithSpace { index } => (
                Severity::Conformance,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // A hint, stale, against a value the field cannot hold: exFAT's fullness is graded
            // the same pair of ways.
            ReadError::FreeCountStale { .. } => (
                Severity::Cosmetic,
                Category::InfoSector,
                Location::default(),
            ),
            ReadError::FreeCountOutOfRange { .. } => (
                Severity::Conformance,
                Category::InfoSector,
                Location::default(),
            ),
            ReadError::ClusterOutOfRange { cluster } => (
                Severity::Structural,
                Category::AllocationTable,
                at(None, Some(*cluster), None),
            ),
            ReadError::SectorOutOfRange { sector, .. } => (
                Severity::Structural,
                Category::BootSector,
                at(Some(*sector), None, None),
            ),
            ReadError::SourceEnds { sector, region } => (
                Severity::Structural,
                match *region {
                    RESERVED_REGION => Category::BootSector,
                    TABLE_REGION => Category::AllocationTable,
                    ROOT_REGION => Category::Directory,
                    _ => Category::DataArea,
                },
                at(Some(*sector), None, None),
            ),
            ReadError::BadChainEntry { cluster, .. }
            | ReadError::CrossLinkedDirectory { cluster } => (
                Severity::Structural,
                Category::AllocationTable,
                at(None, Some(*cluster), None),
            ),
            ReadError::ChainTooLong { start, .. } | ReadError::ChainTooShort { start, .. } => (
                Severity::Structural,
                Category::AllocationTable,
                at(None, Some(*start), None),
            ),
            // The mirror is what a FAT volume has instead of a checksum, so two copies that
            // disagree are self-inconsistent bytes rather than a matter of form.
            ReadError::TableMismatch { cluster, .. } => (
                Severity::Integrity,
                Category::AllocationTable,
                at(None, Some(*cluster), None),
            ),
            ReadError::TablePaddingMismatch { .. } => (
                Severity::Cosmetic,
                Category::AllocationTable,
                Location::default(),
            ),
            ReadError::BadReservedEntry { index, .. } => (
                Severity::Conformance,
                Category::AllocationTable,
                at(None, Some(*index), None),
            ),
            // What a chain is followed through is not a table.
            ReadError::MediaEntryMissing { .. } => (
                Severity::Structural,
                Category::AllocationTable,
                at(None, Some(0), None),
            ),
            // A state a driver left the volume in: the format recording it rather than
            // departing from it, so the volume is well-formed and a strict read carries on.
            // Each is filed where it is recorded — the dirty state where a Linux driver keeps
            // it, the medium failure in the one entry that holds it.
            ReadError::VolumeDirty => (
                Severity::Cosmetic,
                Category::BootSector,
                at(Some(0), None, None),
            ),
            // A field never set, which the format's own checker reads past: the entry is
            // whole and what it says of its time is that none was kept.
            ReadError::UnsetTimestamp { index, .. } => (
                Severity::Cosmetic,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            ReadError::MediaFailure => (
                Severity::Cosmetic,
                Category::AllocationTable,
                at(None, Some(1), None),
            ),
            ReadError::BackupBootSectorDiffers { sector } => (
                Severity::Conformance,
                Category::BootSector,
                at(Some(*sector), None, None),
            ),
            ReadError::BadInfoSector { sector } => (
                Severity::Conformance,
                Category::InfoSector,
                at(Some(*sector), None, None),
            ),
            ReadError::LongNameChecksum { index, .. } | ReadError::OrphanedLongName { index } => (
                Severity::Integrity,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // Slots no name is read from, in front of an entry that is no name either.
            ReadError::LongNameBeforeLabel { index } => (
                Severity::Cosmetic,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // The name reads back whole and unambiguously; what it violates is the
            // format's own cap, which is a matter of conformance rather than of damage.
            ReadError::LongNameTooLong { index, .. } => (
                Severity::Conformance,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // A name a directory cannot hold is not a matter of form: no driver creates one
            // and this crate's writer refuses one, so an entry carrying it describes a tree
            // that does not exist rather than one written to a different convention.
            //
            // A length with no clusters behind it is the same kind of fault one field along:
            // an entry describing bytes that are not there.
            //
            // A directory with no cluster is the same again: an entry describing a directory
            // whose storage is not there. So is a first cluster the volume does not have.
            ReadError::HostileName { index }
            | ReadError::FirstClusterOutOfRange { index, .. }
            | ReadError::SizeWithoutAllocation { index, .. }
            | ReadError::DirectoryWithoutAllocation { index } => (
                Severity::Structural,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // Two names for one directory: every entry parses, and the entries disagree about
            // the tree they make.
            ReadError::RepeatedDirectory { cluster } => (
                Severity::Integrity,
                Category::Directory,
                at(None, Some(*cluster), None),
            ),
            // Every entry parses, and the length and the allocation disagree: the clusters an
            // entry names hold nothing it reads.
            ReadError::AllocationWithoutSize { index, .. } => (
                Severity::Integrity,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            // Every entry parses, and the lengths they record are more than the volume holds.
            ReadError::FilesPastVolume { .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::default(),
            ),
            // Two names a lookup cannot tell apart: every entry parses, and the directory
            // answers one name with two entries.
            ReadError::IndistinguishableNames { index, .. } => (
                Severity::Integrity,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            ReadError::IllFormedLongName { index }
            | ReadError::ReservedCharacter { index, .. }
            | ReadError::UninterpretedShortName { index, .. }
            | ReadError::UninterpretedLabel { index, .. }
            // The names are what departs from the format, and the entries read whole.
            | ReadError::NamesReadAlike { index, .. }
            | ReadError::EntriesAfterEnd { index }
            // Read whole, as a driver reads it, and larger than the format lets a driver grow
            // one.
            | ReadError::DirectoryTooLong { index, .. }
            // A recovered field outside the range the format states for it. The entry reads
            // back whole and one field of it means nothing.
            | ReadError::MalformedTimestamp { index, .. }
            | ReadError::MisplacedVolumeLabel { index } => (
                Severity::Conformance,
                Category::Directory,
                at(None, None, Some(*index)),
            ),
            ReadError::BadDotEntry { .. } => (
                Severity::Conformance,
                Category::Directory,
                Location::default(),
            ),
            // The entry and the tree disagree about where a directory is, as two names for
            // one directory do.
            ReadError::DotEntryTarget { .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::default(),
            ),
            // Space spent on nothing a reader finds: the tree reads the same with the clusters
            // freed, which is what the pinned `fsck.fat` does (observed), and an entry this
            // reader passes over and that checker reads names clusters that look lost here.
            ReadError::LostClusters { first, .. } => (
                Severity::Conformance,
                Category::AllocationTable,
                at(None, Some(*first), None),
            ),
            ReadError::NotFound { .. } | ReadError::NotADirectory { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            ReadError::FileTooLarge { .. }
            | ReadError::PathTooLong { .. }
            | ReadError::WalkTooLarge { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
        };
        Anomaly {
            severity,
            category,
            location,
            detail: self.to_string(),
        }
    }
}

/// The FAT family's half of the shared path resolution: a directory listing to find a name in,
/// matched the way a driver matches one.
///
/// The link half of the trait is defaulted, because the format has none: an entry is a file, a
/// directory, or the volume label, and a path through this volume goes exactly where its
/// components say.
impl<R: Read + Seek> crate::resolve::Resolve for Reader<R> {
    /// The node itself. There is nothing to re-read on the way back up: a FAT [`Node`] is a few
    /// fixed-size fields, so a locator would cost as much as the node — the same reason the
    /// walk's frontier holds one.
    type Ancestor = Node;
    type Node = Node;
    type Error = ReadError;

    fn root_node(&mut self) -> Result<Node, ReadError> {
        Ok(self.root())
    }

    fn ancestor_of(&self, node: &Node) -> Node {
        *node
    }

    fn node_at(&mut self, ancestor: Node) -> Result<Node, ReadError> {
        Ok(ancestor)
    }

    fn is_directory(&self, node: &Node) -> bool {
        node.is_dir()
    }

    fn find_name(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Node>, ReadError> {
        Ok(self.find_stored(dir, name)?.map(|(_, node)| node))
    }

    fn not_found(&self, path: &[u8]) -> ReadError {
        ReadError::NotFound {
            path: path.to_vec(),
        }
    }

    fn not_a_directory(&self, _node: &Node, path: &[u8]) -> ReadError {
        ReadError::NotADirectory {
            path: path.to_vec(),
        }
    }
}

impl<R: Read + Seek> Reader<R> {
    /// What [`find_stored`](Self::find_stored) answers, from the directory's names as one read of
    /// the whole of it gathers them, so that name after name of one directory costs one read.
    fn find_held(&mut self, dir: &Node, name: &[u8]) -> Result<Option<(Vec<u8>, Node)>, ReadError> {
        let at = match dir.storage {
            Storage::Chain(first) => first,
            Storage::RootRegion | Storage::None => 0,
        };
        if self.held_names.of(at, dir).is_none() {
            let decoded = self.charset.interprets();
            let mut names = Names::new();
            self.holding(|reader, deviations| {
                reader.parse_entries(dir, Placement::UNKNOWN, deviations, None, |_, e, _| {
                    let keys = answers_to(&e, decoded);
                    Ok(if names.add(e.name, e.node, keys) {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    })
                })
            })?;
            self.held_names.hold(at, *dir, names);
        }
        let keys = asked_by(name);
        let Some(names) = self.held_names.of(at, dir) else {
            return self.find_stored(dir, name);
        };
        match names.find(&keys) {
            Some((AS_STORED, name, node)) => Ok(Some((name, node))),
            found if names.is_whole() => Ok(found.map(|(_, name, node)| (name, node))),
            _ => self.find_stored(dir, name),
        }
    }

    /// The entry of `dir` that answers to `name`, by the name it is found under and its node.
    fn find_stored(
        &mut self,
        dir: &Node,
        name: &[u8],
    ) -> Result<Option<(Vec<u8>, Node)>, ReadError> {
        // An entry answers to its short name as well as to its long one: the 8.3 alias is a
        // name the volume holds for it, and the one a short-name consumer knows it by.
        //
        // The directory is streamed, as ext's is, and nothing is gathered: an exact match on
        // a long name ends the read where it is, so neither the walk's cap nor an entry past
        // the match can fail a lookup that found its name. Every weaker match is remembered,
        // the first of each kind, in case nothing stronger follows — an exact alias, then a
        // case-folded long name, then a case-folded alias — which is the one case that reads
        // on to the end. A directory a driver wrote holds no name that is another entry's
        // alias, so the order decides nothing there; it is what keeps an exact match ahead
        // of a folded one, and a long name ahead of a short one, in a directory that does.
        //
        // Folded as `lookup_keys` folds it, so what a lookup takes for one name is what a scan
        // reports two entries sharing.
        let decoded = self.charset.interprets();
        let wanted = fold_key(name, true);
        let is_wanted = |held: &[u8], text: bool| {
            if !text || (held.is_ascii() && name.is_ascii()) {
                held.eq_ignore_ascii_case(name)
            } else {
                fold_key(held, true) == wanted
            }
        };
        let mut exact = None;
        let mut exact_alias = None;
        let mut folded = None;
        let mut folded_alias = None;
        self.holding(|reader, deviations| {
            reader.parse_entries(dir, Placement::UNKNOWN, deviations, None, |_, e, _| {
                let stored = |e: &Entry| Some((e.name.clone(), e.node));
                if e.name == name {
                    exact = stored(&e);
                    return Ok(ControlFlow::Break(()));
                }
                if exact_alias.is_none() && e.short_name == name {
                    exact_alias = stored(&e);
                }
                if folded.is_none() && is_wanted(&e.name, e.has_long_name || decoded) {
                    folded = stored(&e);
                }
                if folded_alias.is_none() && is_wanted(&e.short_name, decoded) {
                    folded_alias = stored(&e);
                }
                Ok(ControlFlow::Continue(()))
            })
        })?;
        Ok(exact.or(exact_alias).or(folded).or(folded_alias))
    }
}

/// A walk entry beside what its `..` must name, which the entry itself does not say: the first
/// cluster of the directory it was listed in, or zero where that is the root.
pub(crate) struct Placed {
    entry: WalkEntry,
    parent: u32,
}

/// The FAT family's half of the shared walk: a resolved entry on the frontier, a first
/// cluster as the cycle key, and a directory listing as the children.
impl<R: Read + Seek> crate::walk::Walk for Reader<R> {
    /// A whole node, and the cluster its `..` must name. Unlike the ext family, there is
    /// nothing to re-read at the pop: a FAT [`Node`] is a few fixed-size fields, so a locator
    /// would cost as much as the node.
    type Keep = (Node, u32);
    type Entry = Placed;
    /// The directory's first cluster. The root region has none and is entered once by
    /// construction, so it needs no key.
    type Key = u32;
    type Error = ReadError;

    fn cap(&mut self) -> usize {
        self.limits.max_walk_entries.min(self.max_names())
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, ReadError> {
        let root = self.root();
        let occupied = match root.storage {
            Storage::Chain(start) => vec![start],
            Storage::None | Storage::RootRegion => Vec::new(),
        };
        Ok((
            self.walk_children(&root, &Rc::from(&[][..]), None)?,
            occupied,
        ))
    }

    /// A name's node is read with its listing, so it always leads somewhere.
    fn resolve(
        &mut self,
        pending: crate::walk::Unjoined<(Node, u32)>,
    ) -> Result<Option<Placed>, ReadError> {
        let (path, (node, parent)) = pending.into_joined();
        Ok(Some(Placed {
            entry: WalkEntry { path, node },
            parent,
        }))
    }

    fn descend_key(&self, placed: &Placed) -> Option<u32> {
        let entry = &placed.entry;
        if !entry.node.is_dir() {
            return None;
        }
        match entry.node.storage {
            Storage::Chain(start) => Some(start),
            // A directory entry naming no cluster has no storage to descend into.
            Storage::None | Storage::RootRegion => None,
        }
    }

    fn children(
        &mut self,
        placed: &Placed,
    ) -> Result<Vec<crate::walk::Unjoined<(Node, u32)>>, ReadError> {
        let prefix = Rc::from(placed.entry.path.as_slice());
        self.walk_children(&placed.entry.node, &prefix, Some(placed.parent))
    }

    fn repeated(&mut self, placed: &Placed) -> Result<(), ReadError> {
        let Storage::Chain(cluster) = placed.entry.node.storage else {
            return Ok(());
        };
        self.pass(ReadError::RepeatedDirectory { cluster })
    }

    /// The listing has judged it already: a name listed twice is two names equal once their
    /// case is folded, or two that read as one text, and [`parse_dir`](Reader::parse_dir) holds
    /// every pair of a directory to both under the reader's policy, so one reaching the walk is
    /// one a lenient read passed.
    fn repeated_name(&mut self, _: &crate::walk::Unjoined<(Node, u32)>) -> Result<(), ReadError> {
        Ok(())
    }

    fn too_large(limit: usize) -> ReadError {
        ReadError::WalkTooLarge { limit }
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        Some(&mut self.passed)
    }
}

/// How a read failure classifies in the crate's family-agnostic frame.
impl From<ReadError> for TreeError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Io { kind, message } => TreeError::source(Family::Fat, kind, message),
            ReadError::FileTooLarge { .. } => TreeError::limit(Family::Fat, Bound::FileBytes, &err),
            ReadError::PathTooLong { .. } => TreeError::limit(Family::Fat, Bound::PathBytes, &err),
            ReadError::WalkTooLarge { .. } => TreeError::limit(Family::Fat, Bound::Entries, &err),
            ReadError::BadRange(_) => TreeError::BadRange {
                family: Family::Fat,
                detail: err.to_string(),
            },
            other => TreeError::Malformed {
                family: Family::Fat,
                detail: other.to_string(),
            },
        }
    }
}

/// What a whole-volume [`scan`](Reader::scan) found, in FAT's own taxonomy.
///
/// This is the crate's [`ScanReport`](crate::ScanReport) over FAT's [`Anomaly`]: an anomaly
/// names the subsystem as a [`Category`] value and its place as a [`Location`] of cluster,
/// sector, and entry, which is what a consumer reasoning about a FAT volume wants. The
/// addressing unit is the volume's sector size, so a sector-addressed anomaly projects to the
/// byte offset that sector sits at.
pub type ScanReport = crate::ScanReport<Anomaly>;

/// Where a node's bytes are.
///
/// The domain is closed and the type is exhaustive: a FAT node's storage is a chain, or the
/// one fixed region a FAT12 or FAT16 volume reserves for its root, or nothing at all. There
/// is no fourth, and a fifth arriving *should* break a caller that switches on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Storage {
    /// The node owns no cluster: an empty file, whose entry records a first cluster of zero.
    None,
    /// A cluster chain beginning at this cluster.
    Chain(u32),
    /// The fixed-capacity root directory region of a FAT12 or FAT16 volume, which is not a
    /// chain and has no entry in the file allocation table.
    RootRegion,
}

/// The three times a directory entry records.
///
/// The root directory has none — the format stores no entry for it on any type — which is
/// why [`Node::times`] is an [`Option`] rather than three fields that would have to hold
/// something invented.
///
/// The format records what a clock showed and not the zone it was set to, so each instant is by
/// the [`WriterClock`] the reader was opened with, which is UTC where the caller named none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Times {
    /// When the entry was created, to ten milliseconds, or `None` where the entry's creation
    /// field is wholly zero, which is how the format records a time not kept.
    pub create: Option<Timestamp>,
    /// When it was last accessed, or `None` where the entry's access date is zero, which is
    /// how the format records a date not kept — the same rule the creation field follows. The
    /// format stores a date and no time of day, so a date kept is the midnight it begins with,
    /// by the clock. In a zone ahead of UTC, that is the day before in UTC.
    pub access: Option<Timestamp>,
    /// When it was last written, to two seconds.
    pub modify: Timestamp,
    /// What is in doubt about [`create`](Self::create), where the clock was changed over it.
    pub create_doubt: Option<ClockDoubt>,
    /// What is in doubt about [`modify`](Self::modify), where the clock was changed over it.
    pub modify_doubt: Option<ClockDoubt>,
}

/// A handle to one node: where its bytes are, what it is, how long it is, and when.
///
/// This is what a walk hands back and what every by-node operation takes. There is no
/// number in it, and deliberately: FAT has no inodes, so there is nothing that distinguishes
/// a file from a second name for it — the format has no second names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Node {
    /// Where the node's bytes are.
    pub storage: Storage,
    /// The entry's attribute byte.
    pub attributes: DirAttributes,
    /// The length the entry records, in bytes. Zero for a directory, whose length is
    /// however many clusters its chain holds.
    pub size: u32,
    /// The times the entry records, or `None` for the root directory, which has no entry.
    pub times: Option<Times>,
    /// How far into the volume the entry itself is, or `None` for the root directory: what says
    /// whether a read of the node rests on bytes the reader was told are bad.
    entry_at: Option<u64>,
}

impl Node {
    /// Whether the node is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.attributes.contains(DirAttributes::DIRECTORY)
            || matches!(self.storage, Storage::RootRegion)
    }

    /// Whether the node is the volume label rather than a file or a directory.
    #[must_use]
    pub const fn is_volume_label(&self) -> bool {
        !self.attributes.contains(DirAttributes::DIRECTORY)
            && self.attributes.contains(DirAttributes::VOLUME_ID)
    }
}

/// One resolved directory entry: the name it is found under, the short name it always has,
/// and a handle to what it points at.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Entry {
    /// The name the entry is found under: the long name where it has one, and otherwise the
    /// short name rendered with its dot.
    ///
    /// Always a name a directory can hold. An entry whose name resolves to `.` or `..`, or
    /// carries a path separator or a NUL, is [`HostileName`](ReadError::HostileName) rather
    /// than an [`Entry`], so a path built by joining this onto its directory's stays inside
    /// the tree.
    pub name: Vec<u8>,
    /// The short name, always, rendered with its dot and with the padding trimmed.
    ///
    /// Kept beside the name because the two differing is an observable fact about the volume
    /// rather than an implementation detail: a foreign tool listing the tree shows both
    /// columns, and a name that is already its own short name shows one of them empty.
    ///
    /// **The safety promise above belongs to [`name`](Self::name) alone.** This field shows
    /// the stored bytes, and where a long name is what the entry is found under, these
    /// eleven bytes go unchecked: a crafted volume can put a path separator, a NUL, or a
    /// dot-name here beside a clean long name. Build paths from `name`; treat this as a
    /// display column.
    ///
    /// A byte above ASCII here is not itself a deviation. What
    /// [`UninterpretedShortName`](ReadError::UninterpretedShortName) is about is a name the
    /// reader cannot say the meaning of and is handing back as the name anyway — so it
    /// applies where these eleven bytes *are* [`name`](Self::name), and not where a long
    /// name, which is UTF-16 and unambiguous, is what the entry is found under. A short name
    /// beside a long one is a legacy second record of it.
    pub short_name: Vec<u8>,
    /// Whether the name came from long-name entries rather than from the short name field.
    pub has_long_name: bool,
    /// A handle to what the entry points at.
    pub node: Node,
    /// Whether the long name's units are not well-formed UTF-16, so the text above holds a
    /// replacement character where a unit paired with nothing. Two such names alike as text
    /// are not known to be one name.
    ill_formed: bool,
}

/// One name a [`walk`](Reader::walk) reached: its path, and a handle to what is there.
///
/// There is no number beside the path, unlike the ext family's walk: FAT has no second name
/// for a node, so a path and a node are the same thing and nothing has to distinguish them.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalkEntry {
    /// Absolute path from the volume root, `/`-joined, always beginning with `/`.
    pub path: Vec<u8>,
    /// A handle to what is at the path.
    pub node: Node,
}

/// How a FAT volume is opened: where it begins, how strictly it is read, what it may
/// allocate, how the bytes of a short name above ASCII are interpreted, and which clock its
/// times are by.
///
/// Every input to [`Reader::open_with`] is a field here rather than a parameter, so a knob
/// the reader grows arrives as a field a caller may ignore.
///
/// The first three are the crate's family-agnostic [`OpenOptions`](crate::OpenOptions) and
/// mean exactly what they mean there. The other two are why this type exists: a FAT volume
/// records neither the code page of its short names nor the zone of its times.
///
/// ```
/// # use ferrosys::fat::{OpenOptions, ShortNameCharset};
/// # use ferrosys::ReadPolicy;
/// // A volume inside a partition, read leniently so a scan can describe what is wrong with
/// // it rather than the open refusing it, with its short names read as code page 437.
/// let options = OpenOptions::new()
///     .base(1 << 20)
///     .policy(ReadPolicy::Lenient)
///     .charset(ShortNameCharset::Cp437);
/// # let _ = options;
/// ```
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct OpenOptions {
    /// Where the volume begins, how strictly it is read, and what one read may allocate —
    /// the crate's [`OpenOptions`](crate::OpenOptions), which mean exactly what they mean
    /// there.
    ///
    /// Held rather than flattened, so an input every family takes is added in one place and
    /// reaches every family at once. The three builders below set through it, so a caller
    /// writes `OpenOptions::new().base(..)` either way.
    pub common: crate::OpenOptions,
    /// How the bytes of a short name above ASCII are interpreted. Defaults to
    /// [`ShortNameCharset::Verbatim`], which interprets nothing.
    ///
    /// Naming a page is a claim the caller is making: the volume does not record one, and
    /// there is no field or heuristic that recovers it. What naming one *does* change is the
    /// severity of meeting such a byte — unrecognized bytes are a conformance deviation and
    /// a strict read stops at them, while bytes the caller has said how to read are a
    /// cosmetic remark and a strict read carries on.
    pub charset: ShortNameCharset,
    /// The clock that wrote the volume's times. Defaults to one set to UTC, and right.
    ///
    /// It is a claim the caller is making, as the code page is: the volume records what a clock
    /// showed, and nothing of its zone or of how far it was out.
    pub clock: WriterClock,
}

impl OpenOptions {
    /// Open at the start of the source, strictly, with the default limits, interpreting no
    /// byte of a short name.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: crate::OpenOptions::new(),
            charset: ShortNameCharset::Verbatim,
            clock: WriterClock::new(),
        }
    }

    /// Open a volume that begins `base` bytes into the source.
    #[must_use]
    pub const fn base(mut self, base: u64) -> Self {
        self.common.base = base;
        self
    }

    /// Hold the filesystem to the `len` bytes from its base on.
    #[must_use]
    pub const fn len(mut self, len: u64) -> Self {
        self.common.len = Some(len);
        self
    }

    /// Read under `policy`.
    #[must_use]
    pub const fn policy(mut self, policy: ReadPolicy) -> Self {
        self.common.policy = policy;
        self
    }

    /// Cap what one read may allocate.
    #[must_use]
    pub const fn limits(mut self, limits: Limits) -> Self {
        self.common.limits = limits;
        self
    }

    /// Take `ranges` for the bytes of the source that are not the medium's own.
    #[must_use]
    pub fn bad_ranges(mut self, ranges: crate::BadRanges) -> Self {
        self.common.bad_ranges = ranges;
        self
    }

    /// Take the shared inputs from `common`, leaving this family's own alone.
    #[must_use]
    pub fn common(mut self, common: crate::OpenOptions) -> Self {
        self.common = common;
        self
    }

    /// Interpret the bytes of a short name above ASCII as `charset` gives them.
    #[must_use]
    pub const fn charset(mut self, charset: ShortNameCharset) -> Self {
        self.charset = charset;
        self
    }

    /// Read the volume's times as ones that `clock` wrote.
    #[must_use]
    pub const fn clock(mut self, clock: WriterClock) -> Self {
        self.clock = clock;
        self
    }
}

/// A read-only handle over a FAT volume on any [`Read`] + [`Seek`] source.
///
/// The volume may sit at an arbitrary byte offset within the source — a partition inside a
/// whole-disk image — fixed at open time. Reads seek relative to that offset and return
/// owned buffers, so nothing is borrowed from the source between calls.
pub struct Reader<R> {
    /// The part of the tree a walk through the shared surface is held to, where one was named.
    part: Option<TreePart>,
    /// The names of the directories [`FsTree::child`] last looked in.
    held_names: HeldNames<Node>,
    /// The source, ending where the caller's region does.
    src: Bounded<R>,
    base: u64,
    boot: BootSector,
    layout: FatLayout,
    policy: ReadPolicy,
    limits: Limits,
    charset: ShortNameCharset,
    clock: WriterClock,
    /// The deviations found while validating the parameter block, kept so a scan reports
    /// them without re-deriving the geometry and a lenient caller can see them without one.
    open_anomalies: Vec<Anomaly>,
    /// A window on the file allocation table, at the sector it was read from in whichever copy
    /// that is: one sector, or two where a FAT12 entry in both was read last.
    ///
    /// Following a chain reads one entry at a time and the entries of a chain are usually
    /// near each other, so a window turns a walk of a large file from one seek per cluster
    /// into one per sector. The image is read-only, so a cached window can never go
    /// stale.
    fat_window: Option<(u32, Vec<u8>)>,
    /// Whether the volume records that a driver did not put it down, read at open.
    volume_dirty: bool,
    /// Whether the volume records a failure of its medium, read at open.
    media_failure: bool,
    /// Where a chain walk left off: the chain's first cluster, the index within it, and the
    /// cluster at that index.
    ///
    /// A read at an offset has to skip to the cluster holding it, and skipping from the
    /// start every time makes a sequential read of one file quadratic in its length. Kept
    /// here so a read that continues where the last one stopped resumes rather than
    /// restarts.
    chain_place: ChainPlace,
    /// The clusters the walk in progress has read as directory storage, or `None` between
    /// walks.
    ///
    /// A walk descends into a directory once by its first cluster, and nothing in a table
    /// stops two directories' chains from meeting further along. Reading each directory
    /// cluster once is what holds a walk's reads to the clusters the volume has, where
    /// reading each directory's chain whole would cost the directories times the clusters
    /// they share.
    walk_dirs: Option<ClusterSet>,
    /// The clusters the lengths of the files the walk in progress has reached come to.
    walk_clusters: u64,
    /// The whole sectors the source holds from where the volume begins, which a read past is
    /// answered by rather than tried.
    held_sectors: u32,
    /// The deviations the reads of this reader met and went on past.
    passed: PassedDeviations,
    /// The bytes of the source that are not the medium's own, by the caller's list.
    listed: Listed,
    /// Where the entries of the live table that are in those bytes are read.
    listed_entries: ListedEntries,
    /// The file whose contents a lenient read last went past a fault in, and the first fault
    /// that read met in it. A file is read a window at a time and each window past the fault
    /// meets it again, so each is passed as that first fault: the account holds one per file
    /// and counts every window that met it.
    faulted_file: Option<(Node, ReadError)>,
}

/// What a directory parse does with a deviation it meets.
///
/// One parser serves both dispositions, which is what makes a scan describe a fault exactly
/// as the read that stops at it would have.
enum OnDeviation<'a> {
    /// An ordinary read: fatal under the policy, and otherwise gone past and kept.
    Policy {
        policy: ReadPolicy,
        passed: &'a mut PassedDeviations,
        /// The volume's sector size, which a location is addressed in.
        unit: u32,
    },
    /// A scan: every deviation collected, none fatal.
    Collect {
        findings: &'a mut Findings<Anomaly>,
        /// What ended the directory's chain where the scan claimed it, and so what the scan has
        /// named already.
        claim: Claim,
    },
}

/// What claiming a chain, cluster by cluster, came to.
enum Claim {
    /// The chain was followed to its end, and holds this many bytes.
    Whole(u64),
    /// The node has no chain to claim.
    Absent,
    /// The chain was followed to a fault the scan reported there, which is this one where the
    /// fault was the table's to give.
    Ended(Option<ReadError>),
}

/// Where a directory sits in the tree, as far as the read that reaches it knows: what its `..`
/// entry must name, and the path a finding about it names.
///
/// A walk and a scan come to a directory from its parent and know both; a caller handing
/// [`Reader::read_dir`] a node, and a lookup, know neither, and a read there holds the dot
/// entries to everything the directory says about itself and nothing more.
#[derive(Clone, Copy)]
struct Placement<'p> {
    /// The parent's first cluster as a `..` entry records it — zero where the parent is the
    /// root — or `None` where the read did not come from the parent.
    parent: Option<u32>,
    /// The directory's path, or `None` where the read does not know it.
    path: Option<&'p [u8]>,
}

impl Placement<'_> {
    /// A directory reached without its parent.
    const UNKNOWN: Self = Self {
        parent: None,
        path: None,
    };
}

impl<'p> Placement<'p> {
    /// The directory at `path`, reached from a parent whose first cluster is `parent`.
    const fn at(path: &'p [u8], parent: u32) -> Self {
        Self {
            parent: Some(parent),
            path: Some(path),
        }
    }
}

/// The 11-byte name fields the format gives a subdirectory's first two entries, in slot order.
const DOT_NAMES: [&[u8; 11]; 2] = [b".          ", b"..         "];

impl OnDeviation<'_> {
    /// Record `err`, having happened at `at`. Returns it as an error where the policy in
    /// force makes it fatal.
    fn record(&mut self, at: Location, err: ReadError) -> Result<(), ReadError> {
        let mut anomaly = err.anomaly();
        anomaly.location = anomaly.location.or(at);
        match self {
            OnDeviation::Policy {
                policy,
                passed,
                unit,
            } => passed.hold(*policy, err, &anomaly, *unit),
            OnDeviation::Collect { findings, .. } => {
                findings.push(anomaly);
                Ok(())
            }
        }
    }

    /// Answer for a name field holding a byte above ASCII, which only a code page gives a
    /// meaning: the field of an entry handed back by its short name, and the volume label's,
    /// which `is_label` says it is.
    ///
    /// Naming a charset is what makes the bytes recognized, so the same volume is a
    /// conformance deviation under [`ShortNameCharset::Verbatim`] and a cosmetic remark once
    /// a caller has said how to read it.
    fn above_ascii(
        &mut self,
        charset: ShortNameCharset,
        at: Location,
        index: u32,
        field: &[u8],
        is_label: bool,
    ) -> Result<(), ReadError> {
        let Some(byte) = field.iter().copied().find(|b| *b >= 0x80) else {
            return Ok(());
        };
        let (err, named) = if is_label {
            (
                ReadError::UninterpretedLabel { index, byte },
                "volume label",
            )
        } else {
            (
                ReadError::UninterpretedShortName { index, byte },
                "short name",
            )
        };
        if charset == ShortNameCharset::Verbatim {
            return self.record(at, err);
        }
        if let OnDeviation::Collect { findings, .. } = self {
            let mut anomaly = err.anomaly();
            anomaly.severity = Severity::Cosmetic;
            anomaly.detail = format!(
                "the {named} at entry {index} carries byte {byte:#04x}, above ASCII, read as \
                 code page {}",
                charset.as_str()
            );
            anomaly.location = anomaly.location.or(at);
            findings.push(anomaly);
        }
        Ok(())
    }

    /// Answer for what the listing of the directory at `path` rests on being read from listed
    /// bytes, where a read knows its path. A scan is of the image as it stands, and is told
    /// nothing of the list.
    fn listed(&mut self, rests: &Rests, path: Option<&[u8]>) -> Result<(), ReadError> {
        let OnDeviation::Policy {
            policy,
            passed,
            unit,
        } = self
        else {
            return Ok(());
        };
        let described = |err: &ReadError, location, detail| Anomaly {
            category: Category::Directory,
            location,
            detail,
            ..err.anomaly()
        };
        passed.hold_rests(*policy, rests, path, described, *unit)
    }

    /// Answer for `fault`, which ended a directory's chain after the clusters already read.
    ///
    /// A read holds it to the policy as it holds any deviation. A scan claims every chain
    /// link by link before it reads a directory and names what ends one there, so the same
    /// fault met again by the read of the directory is not a second finding. A fault the claim
    /// did not meet is: claiming a cluster does not read it, so the source ending before one is
    /// met by the read alone.
    fn chain_fault(&mut self, fault: ReadError) -> Result<(), ReadError> {
        if let OnDeviation::Collect {
            claim: Claim::Ended(named),
            ..
        } = self
            && (named.as_ref() == Some(&fault) || !matches!(fault, ReadError::SourceEnds { .. }))
        {
            return Ok(());
        }
        self.record(Location::default(), fault)
    }
}

impl<R: Read + Seek> Reader<R> {
    /// Open the FAT volume at the start of `src` under the default options.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadBootSector`] when the parameter block does not describe a FAT volume,
    /// [`ReadError::Io`] when the source cannot be read, and — under
    /// [`ReadPolicy::Strict`] — whichever deviation the parameter block carries at a severity
    /// the policy is fatal at, [`ReadError::MediaEntryMissing`] where no copy of the table
    /// begins as one, and [`ReadError::SourceTooShort`] where the source ends before the
    /// volume does. A volume a driver left dirty is reported, not refused.
    pub fn open(src: R) -> Result<Self, ReadError> {
        Self::open_with(src, &OpenOptions::new())
    }

    /// Open the FAT volume `src` holds, under `options`.
    ///
    /// The parameter block is validated through the same function detection classifies
    /// with, so a volume detection claims is one this opens and a volume it does not claim
    /// is one this refuses. What the reader adds is a reason.
    ///
    /// Where `options` lists bytes that the live allocation table has an entry in, and the other
    /// table has it outside them, that other is read for the entry.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open), and under [`ReadPolicy::Strict`] [`ReadError::TableMismatch`]
    /// where a table read in place of the live one differs from it outside the listed bytes.
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        let mut src = Bounded::new(src, options.common.base, options.common.len);
        let end = src.seek(SeekFrom::End(0))?;
        let available = end.saturating_sub(options.common.base);
        let sector = read_exact_at(&mut src, options.common.base, BootSector::SIZE)?;
        let boot = BootSector::read_from(&sector)?;
        let layout = layout_from_boot(&boot).map_err(|d| ReadError::BadBootSector {
            field: d.field,
            value: d.value,
        })?;

        let mut open_anomalies = Vec::new();
        let mut passed = PassedDeviations::new();
        let held =
            u32::try_from(available / u64::from(layout.bytes_per_sector)).unwrap_or(u32::MAX);
        // The one deviation the geometry itself carries. A count in the band beside the
        // dividing one is read as the specification reads it, and said to be one a formatter
        // is asked to keep clear of, which under a strict policy is where the open stops.
        if layout.fat_type == FatType::Fat16
            && layout.clusters > MAX_CLUSTERS_FAT12
            && layout.clusters < MIN_CLUSTERS_FAT16
        {
            let err = ReadError::AmbiguousClusterCount {
                clusters: layout.clusters,
            };
            let anomaly = err.anomaly();
            if options.common.policy.is_fatal(anomaly.severity) {
                return Err(err);
            }
            passed.note(anomaly.to_finding(u32::from(boot.bytes_per_sector)));
            open_anomalies.push(anomaly);
        }
        if layout.bytes_per_cluster() > MAX_BYTES_PER_CLUSTER {
            open_anomalies.push(
                ReadError::LargeCluster {
                    bytes: layout.bytes_per_cluster(),
                }
                .anomaly(),
            );
        }

        let mut reader = Self {
            part: None,
            held_names: HeldNames::new(),
            src,
            base: options.common.base,
            boot,
            layout,
            policy: options.common.policy,
            limits: options.common.limits,
            charset: options.charset,
            clock: options.clock,
            open_anomalies,
            fat_window: None,
            volume_dirty: false,
            media_failure: false,
            chain_place: ChainPlace::default(),
            walk_dirs: None,
            walk_clusters: 0,
            held_sectors: held,
            passed,
            listed: Listed::of(&options.common),
            listed_entries: ListedEntries::default(),
            faulted_file: None,
        };
        reader.hold_record(
            "the boot sector",
            0,
            BootSector::SIZE as u64,
            Category::BootSector,
        )?;
        reader.place_listed_entries()?;
        (reader.volume_dirty, reader.media_failure) = reader.volume_state();
        reader.hold_media_entry()?;
        // A source ending before the sectors the block counts, which is where the volume's
        // layout ends and so the last thing an open holds it to.
        let sectors = reader.layout.total_sectors;
        if held < sectors {
            reader.hold_at_open(ReadError::SourceTooShort { sectors, held })?;
        }
        Ok(reader)
    }

    /// Hold `err`, a deviation an open met, to the policy: an error where the policy refuses
    /// it, and otherwise one the open goes past, which the scan reports and
    /// [`passed_deviations`](crate::FsTree::passed_deviations) holds.
    fn hold_at_open(&mut self, err: ReadError) -> Result<(), ReadError> {
        let anomaly = err.anomaly();
        if self.policy.is_fatal(anomaly.severity) {
            return Err(err);
        }
        self.passed
            .note(anomaly.to_finding(self.layout.bytes_per_sector));
        self.open_anomalies.push(anomaly);
        Ok(())
    }

    /// Hold the copies of the table to beginning as a table begins, which is what says the
    /// parameter block places them where they are: entry 0 of some copy has every bit above
    /// its low four set ([`ReadError::MediaEntryMissing`]). A copy the source does not hold
    /// says nothing here, and the read that needs it says where the source ends.
    ///
    /// # Errors
    ///
    /// [`ReadError::MediaEntryMissing`] where no copy begins with the media entry, under a
    /// policy that refuses it, and [`ReadError::Io`] where the source fails.
    fn hold_media_entry(&mut self) -> Result<(), ReadError> {
        let mask = table::entry_mask(self.layout.fat_type);
        let mut first = None;
        let copies = self.first_entries();
        let any_sound = copies.iter().any(|&(_, sound)| sound);
        for (copy, sound) in copies {
            match self.table_entry_in(copy, 0) {
                Ok(found) if found | 0xF == mask => return Ok(()),
                Ok(found) => {
                    first.get_or_insert(found);
                }
                // A listed sector may be one the source fails in, and a copy outside the list
                // has answered.
                Err(ReadError::Io { .. }) if !sound && any_sound => {}
                Err(e @ ReadError::Io { .. }) => return Err(e),
                Err(_) => {}
            }
        }
        match first {
            Some(found) => self.hold_at_open(ReadError::MediaEntryMissing { found }),
            None => Ok(()),
        }
    }

    /// A deviation the read in progress met: an error where the policy refuses it, and
    /// otherwise one the read goes on past, kept for
    /// [`passed_deviations`](crate::FsTree::passed_deviations).
    fn pass(&mut self, err: ReadError) -> Result<(), ReadError> {
        self.holding(|_, deviations| deviations.record(Location::default(), err))
    }

    /// Run `read` with this reader's policy as what it does with a deviation, keeping the ones
    /// it goes on past.
    fn holding<T>(
        &mut self,
        read: impl FnOnce(&mut Self, &mut OnDeviation<'_>) -> Result<T, ReadError>,
    ) -> Result<T, ReadError> {
        let mut passed = std::mem::take(&mut self.passed);
        let mut deviations = OnDeviation::Policy {
            policy: self.policy,
            passed: &mut passed,
            unit: self.layout.bytes_per_sector,
        };
        let out = read(self, &mut deviations);
        debug_assert!(
            self.passed.is_empty(),
            "a read keeps what it passes in one place"
        );
        // The table is read under whatever is reading, so a copy taken in place of listed bytes
        // is kept where that read was not looking.
        passed.spare_all_of(&self.passed);
        self.passed = passed;
        out
    }

    /// How the last driver to have the volume put it down, from the two places a FAT volume
    /// records it, the boot sector's reserved byte and the status bits of table entry 1:
    /// whether it is dirty, and whether its medium failed.
    ///
    /// The byte is read only where the extended boot signature says the record holding it is
    /// present. An entry 1 that cannot be read leaves its two states unrecorded rather than
    /// failing the open: a table that cannot be read fails the first chain that needs it, and
    /// a scan reports it as what it is.
    fn volume_state(&mut self) -> (bool, bool) {
        let volume = self.boot.tail.volume();
        let marked = volume.ext_boot_signature == super::ondisk::EXTENDED_BOOT_SIGNATURE
            && volume.reserved & VOLUME_DIRTY != 0;
        let (clean, no_error) = table::status_bits(self.layout.fat_type);
        let (cleared, failed) = match self.table_entry(1) {
            Ok(entry) => (entry & clean != clean, entry & no_error != no_error),
            Err(_) => (false, false),
        };
        (marked || cleared, failed)
    }

    /// The volume's geometry, as its parameter block describes it.
    ///
    /// This is the same type the planner produces, recovered rather than computed — so a
    /// layout planned and a layout read back from the image it produced compare equal, which
    /// is what makes a format-then-read a round trip rather than two descriptions that
    /// happen to agree.
    #[must_use]
    pub const fn layout(&self) -> &FatLayout {
        &self.layout
    }

    /// The boot sector exactly as it was parsed.
    #[must_use]
    pub const fn boot_sector(&self) -> &BootSector {
        &self.boot
    }

    /// Which of the three types the volume's geometry derives to.
    #[must_use]
    pub const fn fat_type(&self) -> FatType {
        self.layout.fat_type
    }

    /// The strictness this reader was opened under.
    #[must_use]
    pub const fn policy(&self) -> ReadPolicy {
        self.policy
    }

    /// Whether a driver had this volume mounted and did not put it down: the clean-shutdown
    /// bit of table entry 1 cleared, or bit 0 of the boot sector's reserved byte set, which
    /// is where a Linux driver records it.
    ///
    /// The volume is well-formed either way — the record is the format recording a state, not
    /// a departure from it — and it is the one condition under which what the metadata says
    /// and what the volume contains are allowed to differ.
    #[must_use]
    pub const fn volume_dirty(&self) -> bool {
        self.volume_dirty
    }

    /// Whether a driver recorded a failure of the medium this volume is on, in the hard-error
    /// bit of table entry 1.
    #[must_use]
    pub const fn media_failure(&self) -> bool {
        self.media_failure
    }

    /// How this reader interprets the bytes of a short name above ASCII.
    #[must_use]
    pub const fn charset(&self) -> ShortNameCharset {
        self.charset
    }

    /// The root directory.
    ///
    /// Its storage is the fixed region on FAT12 and FAT16 and the chain the parameter block
    /// names on FAT32, and it carries no times, because the format records no entry for it
    /// on any type.
    #[must_use]
    pub fn root(&self) -> Node {
        let storage = match self.layout.fat32 {
            Some(f) => Storage::Chain(f.root_cluster),
            None => Storage::RootRegion,
        };
        Node {
            storage,
            attributes: DirAttributes::DIRECTORY,
            size: 0,
            times: None,
            entry_at: None,
        }
    }

    /// The FAT32 information sector, or `None` on a volume that has no such sector.
    ///
    /// Both of its counts are hints. A driver may update them, ignore them, or leave them
    /// stale, so a reader that trusted one over the file allocation table would be trusting
    /// a cache nothing is obliged to invalidate.
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] when the sector cannot be read, and [`ReadError::BadInfoSector`]
    /// when the sector the parameter block names does not hold one.
    pub fn info_sector(&mut self) -> Result<Option<FsInfo>, ReadError> {
        let Some(fat32) = self.layout.fat32 else {
            return Ok(None);
        };
        let sector = u32::from(fat32.fs_info_sector);
        let bytes = self.read_sectors(sector, 1)?;
        self.hold_record(
            "the information sector",
            u64::from(sector) * u64::from(self.layout.bytes_per_sector),
            bytes.len() as u64,
            Category::InfoSector,
        )?;
        match FsInfo::read_from(&bytes) {
            Ok(info) => Ok(Some(info)),
            Err(_) => Err(ReadError::BadInfoSector { sector }),
        }
    }

    /// The volume label, or `None` for a volume that carries none.
    ///
    /// The authority is the entry in the root directory carrying
    /// [`Attributes::VOLUME_ID`](DirAttributes::VOLUME_ID), which is what a driver and
    /// `fatlabel` both read and what a rename updates. The copy in the boot sector is a
    /// second record of the same thing that nothing keeps in step, so it is used only where
    /// the root holds no such entry.
    ///
    /// The bytes are the eleven-byte field with its trailing padding trimmed, read under
    /// this reader's [`charset`](Self::charset) like any other short name.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if the root directory cannot be read.
    pub fn volume_label(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
        let (found, fault) = self.label_entry()?;
        // The root's chain ending at a fault before a label was met leaves the question
        // open, which a strict read says and a lenient one answers from what was read.
        if let Some(fault) = fault {
            self.pass(fault)?;
        }
        let stored = match found {
            Some(name) => name,
            None => match self.boot_label() {
                None | Some(super::ondisk::VolumeInfo::NO_NAME) => return Ok(None),
                Some(stored) => stored,
            },
        };
        // A field of nothing but padding names nothing.
        let label = volume_label(&stored);
        if label.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.charset.decode(&label)))
    }

    /// The name field of the root directory's volume label entry, and where it holds none, what
    /// ended the root's chain before its end if something did.
    fn label_entry(&mut self) -> Result<(Option<[u8; 11]>, Option<ReadError>), ReadError> {
        let root = self.root();
        let mut found = None;
        // `for_each_slot` hands back *every* slot, live or not, because that is what the
        // scan needs. A label is a live entry like any other, so the free and deleted markers
        // and the end of the directory are applied here — `fatlabel` and every driver read
        // the live label, and a deleted slot or one past the end holds a name the volume no
        // longer answers to.
        let fault = self.for_each_slot::<ReadError>(&root, None, |reader, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    reader.hold_directory(&rests, Some(b""))?;
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let first = slot.entry.name[0];
            if first == NAME_END && !slot.mark_lost {
                return Ok(ControlFlow::Break(()));
            }
            if first == NAME_END || first == NAME_DELETED {
                return Ok(ControlFlow::Continue(()));
            }
            if is_volume_label(slot.entry.attributes) {
                found = Some(slot.entry.name);
                return Ok(ControlFlow::Break(()));
            }
            Ok(ControlFlow::Continue(()))
        })?;
        Ok((found, fault))
    }

    /// The label field of the boot sector, or `None` where its extended signature does not say
    /// the field is there. Without the signature the eleven bytes are whatever the sector holds
    /// at that offset, boot code on a volume old enough to lack them (documented).
    fn boot_label(&self) -> Option<[u8; 11]> {
        let volume = self.boot.tail.volume();
        (volume.ext_boot_signature == super::ondisk::EXTENDED_BOOT_SIGNATURE)
            .then_some(volume.label)
    }

    // -- byte-level access ------------------------------------------------------------

    /// The byte offset of `sector` within the source, or [`None`] where it leaves the 64-bit
    /// range.
    ///
    /// Checked, for the reason every address in this crate is: `base` is the caller's and a
    /// sector number is the volume's, so a sum near the top of the range wraps into a small
    /// offset — which is not a read that fails but a successful read of the wrong bytes.
    /// A volume may count sectors its source does not hold, so nothing bounds the sum but
    /// this.
    fn sector_offset(&self, sector: u32) -> Option<u64> {
        offset_of(
            self.base,
            u64::from(sector),
            u64::from(self.layout.bytes_per_sector),
        )
    }

    /// `count` sectors from `first`, refusing a range the volume does not describe.
    ///
    /// The bound is the volume's own sector count, so a structure naming a sector past the
    /// filesystem is answered rather than read out of whatever follows it in the source. A
    /// sector the volume has and the source does not is [`ReadError::SourceEnds`].
    fn read_sectors(&mut self, first: u32, count: u32) -> Result<Vec<u8>, ReadError> {
        // The refusal names the sector asked for and the volume's own bound: which
        // structure named the sector varies by caller, so pinning the message to one
        // parameter-block field would blame a field whose value may be fine.
        let out_of_range = || ReadError::SectorOutOfRange {
            sector: first,
            total_sectors: self.layout.total_sectors,
        };
        let end = first
            .checked_add(count)
            .filter(|end| *end <= self.layout.total_sectors)
            .ok_or_else(out_of_range)?;
        if end > self.held_sectors {
            return Err(self.source_ends(first.max(self.held_sectors)));
        }
        let offset = self.sector_offset(first).ok_or_else(out_of_range)?;
        let len = count as usize * self.layout.bytes_per_sector as usize;
        Ok(read_exact_at(&mut self.src, offset, len)?)
    }

    /// The source ending before `sector`, named with the part of the volume it is in.
    fn source_ends(&self, sector: u32) -> ReadError {
        let layout = &self.layout;
        let tables_end = layout.reserved_sectors + layout.fats * layout.fat_sectors;
        let region = if sector < layout.reserved_sectors {
            RESERVED_REGION
        } else if sector < tables_end {
            TABLE_REGION
        } else if sector < layout.first_data_sector {
            ROOT_REGION
        } else {
            DATA_REGION
        };
        ReadError::SourceEnds { sector, region }
    }

    /// [`read_sectors`](Self::read_sectors), reading as many of them as the source holds: the
    /// bytes of the sectors before its end, beside what the rest is refused with.
    fn read_held(
        &mut self,
        first: u32,
        count: u32,
    ) -> Result<(Vec<u8>, Option<ReadError>), ReadError> {
        match self.read_sectors(first, count) {
            Ok(bytes) => Ok((bytes, None)),
            Err(short @ ReadError::SourceEnds { sector, .. }) => {
                let bytes = match sector - first {
                    0 => Vec::new(),
                    held => self.read_sectors(first, held)?,
                };
                Ok((bytes, Some(short)))
            }
            Err(e) => Err(e),
        }
    }

    /// How many sectors a read must cover to hold the whole entry `within` bytes into
    /// `sector_in_table`, counted from the start of whichever copy of the table is being read.
    ///
    /// One, but for a FAT12 entry that begins in the last byte of a sector and ends in the
    /// first of the next. One there too where the copy has no next sector, which is an entry
    /// the caller's own bound already refused. A sector the entry is not in is not read, since
    /// a source may fail there.
    ///
    /// The end is the copy's own, not the first copy's. The copies are laid end to end, so
    /// reading one sector past the live table would splice the *next* copy's first entry
    /// onto a FAT12 entry that straddles the boundary, and the value read would belong to
    /// neither. Refusing there is what makes the two ways of reading an entry — the windowed
    /// walk and the copy-by-copy comparison — agree on every entry they both reach.
    const fn table_window_sectors(&self, sector_in_table: u32, within: usize) -> u32 {
        let end = within as u64 + table::entry_span(self.layout.fat_type);
        if end > self.layout.bytes_per_sector as u64
            && sector_in_table.saturating_add(1) < self.layout.fat_sectors
        {
            2
        } else {
            1
        }
    }

    /// The file allocation table's entry for `cluster`, from the copy the volume says is
    /// live, or from another that holds it outside the listed ranges where that one does not.
    ///
    /// Read through the window, so a chain walk pays one read per table sector
    /// rather than one per cluster.
    fn table_entry(&mut self, cluster: u32) -> Result<u32, ReadError> {
        let fat_type = self.layout.fat_type;
        if cluster >= self.layout.max_table_entries() {
            return Err(ReadError::ClusterOutOfRange { cluster });
        }
        let copy = self.copy_for(cluster);
        let offset = table::entry_offset(fat_type, cluster);
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let sector_in_table = u32::try_from(offset / bytes_per_sector)
            .map_err(|_| ReadError::ClusterOutOfRange { cluster })?;
        let within = (offset % bytes_per_sector) as usize;
        let start = self
            .layout
            .fat_start_sector(copy)
            .ok_or(ReadError::ClusterOutOfRange { cluster })?;
        let sector = start
            .checked_add(sector_in_table)
            .ok_or(ReadError::ClusterOutOfRange { cluster })?;

        let window_sectors = self.table_window_sectors(sector_in_table, within);
        let need_reload = match &self.fat_window {
            Some((at, buf)) => {
                *at != sector || buf.len() < window_sectors as usize * bytes_per_sector as usize
            }
            None => true,
        };
        if need_reload {
            let buf = self.read_sectors(sector, window_sectors)?;
            self.fat_window = Some((sector, buf));
        }
        let (_, buf) = self.fat_window.as_ref().expect("just loaded");
        table::read_entry_at(fat_type, &buf[within..], cluster)
            .ok_or(ReadError::ClusterOutOfRange { cluster })
    }

    // -- the listed bytes -------------------------------------------------------------

    /// `read`, asking nothing of the ranges the reader was told are bad: for what looks at the
    /// volume's records and hands back nothing that rests on them.
    fn unasked<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        let listed = std::mem::replace(&mut self.listed, Listed::none());
        let out = read(self);
        self.listed = listed;
        out
    }

    /// Hold the record in the `len` bytes `at` bytes into the volume, `what` in words and of
    /// `category`, to the listed ranges.
    fn hold_record(
        &mut self,
        what: &'static str,
        at: u64,
        len: u64,
        category: Category,
    ) -> Result<(), ReadError> {
        let met: Vec<BadRange> = self.listed.within(at, len).collect();
        let location = Location {
            sector: self.sector_of(at),
            ..Location::default()
        };
        let described = |err: &ReadError| Anomaly {
            category,
            location,
            ..err.anomaly()
        };
        let unit = self.layout.bytes_per_sector;
        self.passed
            .hold_listed(self.policy, what, &met, described, unit)
    }

    /// Hold what the listing of the directory at `path` rests on to the listed ranges, for a
    /// read that is not a directory parse, whose deviations are its own.
    fn hold_directory(&mut self, rests: &Rests, path: Option<&[u8]>) -> Result<(), ReadError> {
        self.holding(|_, deviations| deviations.listed(rests, path))
    }

    /// The sector the byte `at` bytes into the volume is in.
    fn sector_of(&self, at: u64) -> Option<u32> {
        u32::try_from(at / u64::from(self.layout.bytes_per_sector)).ok()
    }

    /// The listed bytes the entry for `cluster` is read from.
    fn listed_link(&self, cluster: u32) -> Vec<BadRange> {
        self.listed_links(cluster, 1).collect()
    }

    /// Hold what the allocation table says to the listed bytes `met` that it was read from, at
    /// `location`. The finding ends on `also`.
    fn hold_table(
        &mut self,
        met: &[BadRange],
        location: Location,
        also: &str,
    ) -> Result<(), ReadError> {
        let described = |err: &ReadError| Anomaly {
            category: Category::AllocationTable,
            location,
            detail: format!("{err}{also}"),
            ..err.anomaly()
        };
        let unit = self.layout.bytes_per_sector;
        self.passed
            .hold_listed(self.policy, "the allocation table", met, described, unit)
    }

    /// The listed bytes the directory entry `node` was read from is in.
    fn listed_entry(&self, node: &Node) -> Vec<BadRange> {
        node.entry_at.map_or_else(Vec::new, |at| {
            self.listed.within(at, DIR_ENTRY_SIZE as u64).collect()
        })
    }

    /// What a listing of directory `node` rests on before any of its storage is read: the entry
    /// that names it, where that is in listed bytes.
    fn rests_on_entry(&self, node: &Node) -> Option<Rests> {
        let met = self.listed_entry(node);
        (!met.is_empty()).then(|| Rests {
            what: "the directory's own entry",
            met,
            at: Location {
                sector: node.entry_at.and_then(|at| self.sector_of(at)),
                ..Location::default()
            },
            again: false,
        })
    }

    /// Hold the table's entry for `cluster`, met following a chain for its clusters alone, to
    /// the listed ranges.
    fn hold_link(&mut self, cluster: u32) -> Result<(), ReadError> {
        let met = self.listed_link(cluster);
        let at = Location {
            cluster: Some(cluster),
            ..Location::default()
        };
        self.hold_table(&met, at, "")
    }

    /// [`next_cluster`](Self::next_cluster), for a read of a file's contents, adding to `doubts`
    /// the listed bytes it goes on through.
    fn next_of_contents(
        &mut self,
        cluster: u32,
        doubts: &mut Vec<BadRange>,
    ) -> Result<Option<u32>, ReadError> {
        let met = self.listed_link(cluster);
        self.passed.follow_through(self.policy, doubts, met);
        self.next_cluster(cluster)
    }

    /// Hold the bytes `given` of file `node` to the entry they were found by, which leaves all of
    /// them in doubt where it is in listed bytes.
    fn hold_entry(&mut self, node: &Node, given: std::ops::Range<u64>) -> Result<(), ReadError> {
        let met = self.listed_entry(node);
        let len = given.end.saturating_sub(given.start);
        Ok(self.passed.hold_made(
            self.policy,
            "the file's directory entry",
            met,
            given.start,
            len,
        )?)
    }

    /// Hold the `len` bytes of a file from `place` on to the links the chain was followed
    /// through to reach them, each of which leaves in doubt all that is past it.
    fn hold_links(&mut self, place: u64, len: u64) -> Result<(), ReadError> {
        if self.chain_place.doubts.is_empty() {
            return Ok(());
        }
        let met = self.chain_place.doubts.iter().cloned();
        Ok(self.passed.hold_made(
            self.policy,
            "the chain of the file's clusters",
            met,
            place,
            len,
        )?)
    }

    // -- chains -----------------------------------------------------------------------

    /// The cluster that follows `cluster` in its chain, or `None` where the chain ends.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadChainEntry`] for a value no chain may contain, and
    /// [`ReadError::ClusterOutOfRange`] for one naming a cluster the volume does not have.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, ReadError> {
        let fat_type = self.layout.fat_type;
        let entry = self.table_entry(cluster)?;
        if table::is_end_of_chain(fat_type, entry) {
            return Ok(None);
        }
        if !table::is_cluster(fat_type, entry) {
            return Err(ReadError::BadChainEntry { cluster, entry });
        }
        if entry - 2 >= self.layout.clusters {
            return Err(ReadError::ClusterOutOfRange { cluster: entry });
        }
        Ok(Some(entry))
    }

    /// The cluster at `index` in the chain beginning at `start`, or `None` where the chain
    /// is shorter than that.
    ///
    /// Resumes from [`chain_place`](Self::chain_place) where it can, so reading one file
    /// in order costs one pass over its chain rather than one per call.
    fn cluster_at(&mut self, start: u32, index: u64) -> Result<Option<u32>, ReadError> {
        let clusters = self.layout.clusters;
        let mut place = std::mem::take(&mut self.chain_place);
        let sought = place.seek(start, index, clusters, |cluster, doubts| {
            self.next_of_contents(cluster, doubts)
        });
        self.chain_place = place;
        sought?.cluster(
            || ReadError::ClusterOutOfRange { cluster: start },
            || ReadError::ChainTooLong { start, clusters },
        )
    }

    /// The whole chain beginning at `start`, in order.
    ///
    /// Two bounds apply, and the tighter one wins. The structural bound is the volume's
    /// cluster count: a chain returning to a cluster it holds is refused at that cluster, so
    /// a list holds each cluster once. The caller's is [`Limits::max_walk_entries`], since a chain is collected whole for the
    /// same reason a walk is and a maximal FAT32 chain is four bytes times a quarter of a
    /// billion clusters. Reaching either is an error rather than a shortened list: a caller
    /// handed part of a chain would follow it somewhere the file does not go.
    ///
    /// # Errors
    ///
    /// [`ReadError::ClusterOutOfRange`] or [`ReadError::BadChainEntry`] where the chain
    /// leaves the volume, [`ReadError::ChainTooLong`] where it does not end, and
    /// [`ReadError::WalkTooLarge`] where it is longer than the caller's cap.
    pub fn chain(&mut self, start: u32) -> Result<Vec<u32>, ReadError> {
        if start < 2 || start - 2 >= self.layout.clusters {
            return Err(ReadError::ClusterOutOfRange { cluster: start });
        }
        let cap = self.limits.max_walk_entries;
        let mut out = vec![start];
        let mut held = ClusterSet::new(self.layout.clusters);
        held.insert(start);
        let mut current = start;
        loop {
            self.hold_link(current)?;
            let Some(next) = self.next_cluster(current)? else {
                break;
            };
            // The first cluster met twice, which is where a chain that does not end is known
            // not to: the list is refused there, and holds each cluster once until then.
            if !held.insert(next) {
                return Err(ReadError::ChainTooLong {
                    start,
                    clusters: self.layout.clusters,
                });
            }
            if out.len() >= cap {
                return Err(ReadError::WalkTooLarge { limit: cap });
            }
            out.push(next);
            current = next;
        }
        Ok(out)
    }

    // -- directories ------------------------------------------------------------------

    /// Hand every 32-byte slot of a directory's storage to `visit`, in order.
    ///
    /// What the slots up to the directory's end mark are read from, and what led to them, is
    /// handed to `visit` in front of them where it is in listed bytes. Nothing past the mark is
    /// a name, so what lies there is not asked about. A mark that is itself in listed bytes ends
    /// nothing, and its slot is handed on as [`mark_lost`](Slot::mark_lost).
    ///
    /// One region is held at a time — the fixed root region, or a single cluster — so what
    /// this allocates is the largest region the geometry defines and not the directory's own
    /// size. That is the difference between a bound the *structure* implies and one a caller
    /// can rely on: a crafted directory whose chain spans the volume is the volume's size,
    /// and reading it whole would be an allocation the size of the image however tight a
    /// [`Limits`] the caller set. Streaming it costs one cluster whatever the chain does.
    ///
    /// `visit` says whether to keep going, so a caller that has found what it came for stops
    /// rather than reading the rest of the chain.
    ///
    /// `read` is the clusters a traversal has read as directory storage, where the read is
    /// one of a traversal's: each cluster this reads joins it, and the chain ends at the
    /// first one already there.
    ///
    /// A chain that cannot be followed further ends the directory after the clusters before
    /// the fault, every slot of which was handed to `visit`: the fault is the `Some` this
    /// returns, for the caller to hold to its policy. So does storage the source ends before,
    /// after the sectors it holds. `None` is a directory read to its end or to where `visit`
    /// stopped it.
    ///
    /// # Errors
    ///
    /// Whatever `visit` returns, and a [`ReadError`] where the source cannot be read.
    fn for_each_slot<E: From<ReadError>>(
        &mut self,
        node: &Node,
        mut read: Option<&mut ClusterSet>,
        mut visit: impl FnMut(&mut Self, Step) -> Result<ControlFlow<()>, E>,
    ) -> Result<Option<ReadError>, E> {
        let entries_per_sector = (self.layout.bytes_per_sector as usize / DIR_ENTRY_SIZE).max(1);
        // Where the next slot sits, carried across regions: the index counts the whole
        // directory, and the sector is recomputed within each region from the index.
        let mut index = 0u32;
        // Whether the end mark was met, and whether a link of the chain was in listed bytes.
        let mut ended = false;
        let mut doubted = false;
        if let Some(rests) = self.rests_on_entry(node) {
            let _ = visit(self, Step::Listed(rests))?;
        }

        // What is left to read. The fixed root region is one region and a chain is one per
        // cluster, which is the only difference between the two shapes.
        let mut next = match node.storage {
            Storage::None => None,
            Storage::RootRegion => self
                .layout
                .root_dir_start_sector()
                .map(|first| (first, self.layout.root_dir_sectors, None)),
            Storage::Chain(start) => Some((0, 0, Some(start))),
        };
        // Clusters this read has been to. A chain returning to one never ends, and following
        // it to the volume's cluster count would read the same clusters that many times
        // before the refusal, so a repeat ends the chain the moment it is seen.
        //
        // The set is the answer this file gives that question everywhere it is asked, and
        // costs what the chain holds rather than what the volume does.
        let mut own = ClusterSet::new(self.layout.clusters);
        if let Storage::Chain(start) = node.storage {
            own.insert(start);
            if let Some(read) = read.as_deref_mut()
                && !read.insert(start)
            {
                return Ok(Some(ReadError::CrossLinkedDirectory { cluster: start }));
            }
        }

        while let Some((mut first, mut count, cluster)) = next {
            if let Some(current) = cluster {
                first = match self.layout.cluster_start_sector(current) {
                    Some(first) => first,
                    None => return Ok(Some(ReadError::ClusterOutOfRange { cluster: current })),
                };
                count = self.layout.sectors_per_cluster;
            }
            let (bytes, short) = self.read_held(first, count).map_err(E::from)?;
            let region = u64::from(first) * u64::from(self.layout.bytes_per_sector);
            // How many bytes the listing rests on, where that was asked.
            let mut held = 0;
            if !ended && !self.listed.is_empty() {
                (held, ended) = crate::walk::rests_on(&bytes, |at| {
                    self.listed.within(region + at as u64, 1).next().is_some()
                });
                let met: Vec<BadRange> = self.listed.within(region, held as u64).collect();
                if let Some(from) = met.first() {
                    let from = region + self.listed.in_file(from, region, 0).offset;
                    let rests = Rests {
                        what: "the directory's storage",
                        at: Location {
                            sector: self.sector_of(from),
                            ..Location::default()
                        },
                        met,
                        again: false,
                    };
                    let _ = visit(self, Step::Listed(rests))?;
                }
            }
            for (i, chunk) in bytes.as_chunks::<DIR_ENTRY_SIZE>().0.iter().enumerate() {
                // Every chunk is exactly `DIR_ENTRY_SIZE` bytes, so the parse cannot be
                // short; the error path stands because the parser is fallible in general.
                let Ok(entry) = DirEntry::read_from(chunk) else {
                    continue;
                };
                let slot = Slot {
                    entry,
                    index,
                    sector: first + (i / entries_per_sector) as u32,
                    at: region + (i * DIR_ENTRY_SIZE) as u64,
                    mark_lost: crate::walk::mark_is_lost(i, chunk[0], held),
                };
                index = index.saturating_add(1);
                if visit(self, Step::Slot(slot))?.is_break() {
                    return Ok(None);
                }
            }
            if short.is_some() {
                return Ok(short);
            }
            if let Some(current) = cluster
                && !ended
            {
                let met = self.listed_link(current);
                if !met.is_empty() {
                    let rests = Rests {
                        what: "the chain of the directory's clusters",
                        met,
                        at: Location {
                            cluster: Some(current),
                            ..Location::default()
                        },
                        again: doubted,
                    };
                    doubted = true;
                    let _ = visit(self, Step::Listed(rests))?;
                }
            }

            next = match cluster {
                None => None,
                Some(current) => match self.next_cluster(current) {
                    Ok(None) => None,
                    Ok(Some(following)) => {
                        if !own.insert(following) {
                            let Storage::Chain(start) = node.storage else {
                                unreachable!("only a chain steps between clusters")
                            };
                            return Ok(Some(ReadError::ChainTooLong {
                                start,
                                clusters: self.layout.clusters,
                            }));
                        }
                        if let Some(read) = read.as_deref_mut()
                            && !read.insert(following)
                        {
                            return Ok(Some(ReadError::CrossLinkedDirectory {
                                cluster: following,
                            }));
                        }
                        Some((0, 0, Some(following)))
                    }
                    // What the table holds where the chain's next link would be, or the
                    // source ending before that entry: the chain's own fault, and the end of
                    // what the directory holds.
                    Err(
                        fault @ (ReadError::BadChainEntry { .. }
                        | ReadError::ClusterOutOfRange { .. }
                        | ReadError::SourceEnds { .. }),
                    ) => return Ok(Some(fault)),
                    // The table could not be read, which is the source's failure.
                    Err(e) => return Err(E::from(e)),
                },
            };
        }
        Ok(None)
    }

    /// The entries of a directory, with long names reassembled.
    ///
    /// The volume label entry and the dot entries are not among them: the first is
    /// [`volume_label`](Self::volume_label)'s and the other two are the walk's own business,
    /// and none of the three is a name a consumer of a tree wants handed to it. The dot
    /// entries are recognized by their eleven-byte name field, which is where the format
    /// defines them, so a long-name run attached to one does not make it a name in the tree.
    ///
    /// Every name that *is* handed back is one a directory can hold. A name resolving to `.`
    /// or `..`, or carrying a path separator or a NUL, is
    /// [`HostileName`](ReadError::HostileName) — an error under [`ReadPolicy::Strict`] and a
    /// finding a [`scan`](Self::scan) collects, never an entry in the returned list.
    ///
    /// The directory's storage is read a region at a time and never held whole, so what one
    /// call allocates is the entries it produces plus a single cluster — the volume's size
    /// does not enter into it, however many clusters a directory chains together. The
    /// entries themselves are bounded by [`Limits::max_walk_entries`] and by the volume's
    /// whole directory capacity, whichever is smaller.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants when the directory's storage cannot be read,
    /// [`ReadError::WalkTooLarge`] when it holds more entries than that bound, and — under
    /// [`ReadPolicy::Strict`] — whichever deviation its entries carry, including
    /// [`ReadError::HostileName`].
    pub fn read_dir(&mut self, node: &Node) -> Result<Vec<Entry>, ReadError> {
        self.holding(|reader, deviations| {
            reader.parse_dir(node, Placement::UNKNOWN, deviations, None)
        })
    }

    /// A directory's entries gathered into a list, held to [`Limits::max_walk_entries`] and
    /// the volume's whole directory capacity.
    fn parse_dir(
        &mut self,
        node: &Node,
        placement: Placement<'_>,
        deviations: &mut OnDeviation<'_>,
        read: Option<&mut ClusterSet>,
    ) -> Result<Vec<Entry>, ReadError> {
        // The directory's own entries are held, and its storage is not: a crafted directory
        // is bounded by what a caller allowed rather than by how many clusters it chained
        // together. The structural half of the cap is the volume's whole directory capacity,
        // which a well-formed directory can never reach.
        let cap = self.limits.max_walk_entries.min(self.max_names());
        let mut out: Vec<Entry> = Vec::new();
        // Every name the directory answers to, folded as a driver compares it, beside the
        // entry that first carried it. A second entry carrying one is reported once the whole
        // directory is read, since `deviations` is the parser's while it runs.
        let mut names: std::collections::HashMap<Vec<u8>, u32> = std::collections::HashMap::new();
        let mut repeats = Vec::new();
        // The entry each of `out` is, for naming one after the directory is read.
        let mut indexes = Vec::new();
        let decoded = self.charset.interprets();
        self.parse_entries(node, placement, deviations, read, |_, entry, at| {
            if out.len() >= cap {
                return Err(ReadError::WalkTooLarge { limit: cap });
            }
            let index = at.entry.unwrap_or_default();
            let keys = lookup_keys(&entry, decoded);
            if let Some(&first) = keys.iter().find_map(|key| names.get(key)) {
                repeats.push((at, ReadError::IndistinguishableNames { index, first }));
            }
            for key in keys {
                names.entry(key).or_insert(index);
            }
            indexes.push(index);
            out.push(entry);
            Ok(ControlFlow::Continue(()))
        })?;
        for (at, repeat) in repeats {
            deviations.record(at, repeat)?;
        }
        let texts = out.iter().map(|entry| (&entry.name[..], entry.ill_formed));
        for (again, first) in read_alike(texts) {
            let (index, first) = (indexes[again], indexes[first]);
            deviations.record(
                Location::default(),
                ReadError::NamesReadAlike { index, first },
            )?;
        }
        Ok(out)
    }

    /// The shared directory parser, which is the one place an entry's bytes become a name.
    ///
    /// Each entry is handed to `each` as it is assembled, and `each` says whether to go on,
    /// so a lookup stops at the name it came for rather than reading the directory to its end.
    /// Nothing is held but the long-name run in flight.
    ///
    /// It is also where a subdirectory's `.` and `..` are held to the format, since they are
    /// its first two slots and every read passes them: the name field, the directory
    /// attribute, and the cluster `.` names, wherever the directory is read; the cluster `..`
    /// names, where `placement` says what the parent is; and a dot entry anywhere else.
    fn parse_entries(
        &mut self,
        node: &Node,
        placement: Placement<'_>,
        deviations: &mut OnDeviation<'_>,
        read: Option<&mut ClusterSet>,
        mut each: impl FnMut(&mut Self, Entry, Location) -> Result<ControlFlow<()>, ReadError>,
    ) -> Result<(), ReadError> {
        if !node.is_dir() {
            return Err(ReadError::NotADirectory { path: Vec::new() });
        }
        let is_root = matches!(node.storage, Storage::RootRegion)
            || self
                .layout
                .fat32
                .is_some_and(|f| node.storage == Storage::Chain(f.root_cluster));
        let charset = self.charset;
        let fat_type = self.layout.fat_type;
        let mut pending = LongName::default();
        let mut ended = false;
        let mut reported_after_end = false;
        let mut last_slot = None;
        // How many slots were read, and whether the read stopped because `each` asked it to:
        // a directory whose storage ends before its second slot holds no `..`, and one a
        // lookup stopped reading early holds whatever it holds.
        let mut slots = 0u32;
        let mut stopped = false;
        // Volume labels met in the root, the first of which is the volume's.
        let mut labels = 0u32;
        let own = match node.storage {
            Storage::Chain(start) => start,
            Storage::None | Storage::RootRegion => 0,
        };
        let shown = |path: Option<&[u8]>| {
            path.map_or_else(String::new, |p| {
                format!("{}: ", crate::escape::printable(p))
            })
        };

        let fault = self.for_each_slot::<ReadError>(node, read, |reader, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    deviations.listed(&rests, placement.path)?;
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let index = slot.index;
            let at = Location {
                sector: Some(slot.sector),
                cluster: None,
                entry: Some(index),
            };
            last_slot = Some((at, index));
            slots = index.saturating_add(1);
            // The format bounds the directory's own size, so the first slot past it is the
            // finding wherever it lies: a used entry, a free one, or one past the end marker.
            // The read goes on, as a driver's does.
            if u64::from(index) == MAX_DIRECTORY_ENTRIES {
                deviations.record(
                    at,
                    ReadError::DirectoryTooLong {
                        index,
                        limit: MAX_DIRECTORY_BYTES,
                    },
                )?;
            }
            let entry = slot.entry;
            let first = entry.name[0];

            // A subdirectory's first two slots are its `.` and `..`, before anything else
            // about the slot is decided: an end marker, a deleted entry, or a long-name slot
            // there is the dot entry missing, as much as another name is.
            if !is_root && let Some(&want) = DOT_NAMES.get(index as usize) {
                let dot = if index == 0 { "." } else { ".." };
                let is_dot = !ended
                    && first != NAME_END
                    && first != NAME_DELETED
                    && !entry.attributes.is_long_name()
                    && entry.name == *want;
                if !is_dot {
                    deviations.record(
                        at,
                        ReadError::BadDotEntry {
                            detail: format!(
                                "{}entry {index} is not the `{dot}` entry the format puts there",
                                shown(placement.path)
                            ),
                        },
                    )?;
                } else {
                    if !entry.attributes.contains(DirAttributes::DIRECTORY) {
                        deviations.record(
                            at,
                            ReadError::BadDotEntry {
                                detail: format!(
                                    "{}the `{dot}` entry does not carry the directory attribute",
                                    shown(placement.path)
                                ),
                            },
                        )?;
                    }
                    let expected = if index == 0 {
                        Some(own)
                    } else {
                        placement.parent
                    };
                    let found = first_cluster(&entry, fat_type);
                    if let Some(expected) = expected
                        && found != expected
                    {
                        deviations.record(
                            at,
                            ReadError::DotEntryTarget {
                                path: placement.path.unwrap_or_default().to_vec(),
                                name: dot,
                                found,
                                expected,
                            },
                        )?;
                    }
                }
            }

            if ended {
                // Everything after the end marker should be free. A used slot there is
                // storage no reader reaches — including this one: every driver stops at the
                // marker, so yielding what is past it would show a caller names that nothing
                // else on the volume can see. It is reported once rather than once per slot,
                // and never handed back.
                if first != NAME_END && !reported_after_end {
                    deviations.record(at, ReadError::EntriesAfterEnd { index })?;
                    reported_after_end = true;
                }
                return Ok(ControlFlow::Continue(()));
            }
            if first == NAME_END {
                // A run still in flight at the end marker decorated nothing: the marker
                // says the names are over, so the run's slots are storage no driver reads
                // a name out of.
                if !matches!(pending.take(), LongRun::None) {
                    deviations.record(at, ReadError::OrphanedLongName { index })?;
                }
                // The names go on past a mark in listed bytes, whose slot is lost.
                ended = !slot.mark_lost;
                return Ok(ControlFlow::Continue(()));
            }
            if first == NAME_DELETED {
                // The classic shape of this corruption: the short entry was deleted and
                // its long-name slots were not, so the run in flight belongs to nothing.
                if !matches!(pending.take(), LongRun::None) {
                    deviations.record(at, ReadError::OrphanedLongName { index })?;
                }
                return Ok(ControlFlow::Continue(()));
            }
            if entry.attributes.is_long_name() {
                let lfn = LfnEntry::read_from(&raw_bytes(&entry))?;
                // The bytes a short entry keeps its case and the low half of its cluster in are
                // a long-name entry's type and a cluster field it has no use for.
                for (value, field) in [
                    (u16::from(entry.case_flags), "type"),
                    (entry.first_cluster_lo, "first cluster"),
                ] {
                    if value != 0 {
                        deviations.record(at, ReadError::ReservedEntryBits { index, field })?;
                    }
                }
                if pending.accept(&lfn) {
                    // A fresh sequence start wiped a run still being assembled, whose
                    // slots now belong to nothing.
                    deviations.record(at, ReadError::OrphanedLongName { index })?;
                }
                return Ok(ControlFlow::Continue(()));
            }

            // A short entry ends whatever run preceded it.
            if entry.case_flags & !(NT_LOWER_BASE | NT_LOWER_EXT) != 0 {
                deviations.record(
                    at,
                    ReadError::ReservedEntryBits {
                        index,
                        field: "case byte",
                    },
                )?;
            }
            let run = pending.take();
            let short_name = render_short(&entry.name, entry.case_flags, charset);

            // No entry carrying the volume-label attribute is a name in the tree. One that is a
            // label by the one definition is the volume's label in the root, misplaced
            // elsewhere, and a second label after the first; one carrying the directory
            // attribute as well is neither a label nor a directory.
            if entry.attributes.contains(DirAttributes::VOLUME_ID) {
                if !is_volume_label(entry.attributes) {
                    deviations.record(at, ReadError::LabelWithDirectoryAttribute { index })?;
                } else if !is_root {
                    deviations.record(at, ReadError::MisplacedVolumeLabel { index })?;
                } else {
                    labels += 1;
                    if labels > 1 {
                        deviations.record(at, ReadError::SecondVolumeLabel { index })?;
                    }
                    if entry.name[0] == b' ' {
                        deviations.record(at, ReadError::LabelBeginsWithSpace { index })?;
                    }
                    // Held to what the writer refuses in one. Padding is spaces, so a label
                    // of fewer than eleven bytes holds nothing else after them.
                    if let Some(&byte) = entry
                        .name
                        .iter()
                        .find(|&&byte| super::materialize::is_reserved_label_byte(byte))
                    {
                        deviations.record(at, ReadError::LabelForbiddenByte { index, byte })?;
                    }
                    if first_cluster(&entry, fat_type) != 0 || entry.size != 0 {
                        deviations.record(at, ReadError::LabelWithStorage { index })?;
                    }
                    // The label is read under the code page a short name is, and a byte
                    // above ASCII in it is the same question asked of the same field.
                    deviations.above_ascii(charset, at, index, &entry.name, true)?;
                }
                // A run in front of a label belongs to nothing: the format hangs a long name
                // off an ordinary entry alone, and a label is not a name in the tree under
                // any circumstances. In front of the entry that is neither a label nor a
                // directory, it is a run that decorates nothing.
                if !matches!(run, LongRun::None) {
                    let debris = if is_volume_label(entry.attributes) {
                        ReadError::LongNameBeforeLabel { index }
                    } else {
                        ReadError::OrphanedLongName { index }
                    };
                    deviations.record(at, debris)?;
                }
                return Ok(ControlFlow::Continue(()));
            }
            // The dot entries, recognized by the field the format defines them in. A run of
            // long-name entries in front of one decorates nothing: what the format says
            // sits in these two slots is a directory's link to itself and to its parent,
            // and a name hung off one of them is not an entry the directory holds. The
            // *name* is rightly dropped, and the run is reported as one that decorates
            // nothing. One anywhere but the first two slots of a subdirectory is passed over
            // all the same, and reported: the format puts none there.
            if crate::path::is_dot_entry(&short_name) {
                if !matches!(run, LongRun::None) {
                    deviations.record(at, ReadError::OrphanedLongName { index })?;
                }
                if is_root || index >= 2 {
                    deviations.record(
                        at,
                        ReadError::BadDotEntry {
                            detail: format!(
                                "{}entry {index} is a `{}` entry, where the format puts none",
                                shown(placement.path),
                                crate::escape::printable(&short_name)
                            ),
                        },
                    )?;
                }
                return Ok(ControlFlow::Continue(()));
            }

            let mut has_long_name = false;
            let mut replaced = false;
            let mut name = None;
            match run {
                LongRun::None => {}
                LongRun::Incomplete => {
                    deviations.record(at, ReadError::OrphanedLongName { index })?;
                }
                LongRun::Complete {
                    units,
                    checksum,
                    padded,
                } => {
                    if !padded {
                        deviations.record(at, ReadError::LongNamePadding { index })?;
                    }
                    let expected = entry.lfn_checksum();
                    if checksum != expected {
                        deviations.record(
                            at,
                            ReadError::LongNameChecksum {
                                index,
                                found: checksum,
                                expected,
                            },
                        )?;
                    } else {
                        // Twenty entries carry up to 260 units and the format caps a name
                        // at 255, so a run can be whole and still hold a name no volume of
                        // this family should carry — one this crate's own writer refuses.
                        // The name is read anyway, so the tree stays enumerable.
                        if units.len() > super::name::MAX_NAME_UNITS {
                            deviations.record(
                                at,
                                ReadError::LongNameTooLong {
                                    index,
                                    units: units.len(),
                                },
                            )?;
                        }
                        let (decoded, ill_formed) = decode_utf16(&units);
                        if ill_formed {
                            deviations.record(at, ReadError::IllFormedLongName { index })?;
                        }
                        has_long_name = true;
                        replaced = ill_formed;
                        name = Some(decoded);
                    }
                }
            }

            let name = match name {
                Some(name) => name,
                None => {
                    // Falling back to the short name is where its code page matters, so the
                    // deviation is raised for the name that is actually handed back.
                    deviations.above_ascii(charset, at, index, &short_name, false)?;
                    charset.decode(&short_name)
                }
            };

            // The resolved name is what a caller receives and what a path is built from, so
            // it is where a name no directory can hold is refused. Either field reaches it,
            // and a long-name run reaches it past every test above: the run is reassembled
            // after the dot entries are recognized by their name field, so one spelling `..`
            // belongs to an ordinary short entry and is well-formed in every other way.
            // Refusing it here keeps the four names out of every surface at once — the entry
            // list, a walk's paths, and an archive built from them.
            if is_hostile_component(&name) {
                deviations.record(at, ReadError::HostileName { index })?;
                return Ok(ControlFlow::Continue(()));
            }
            // What the format reserves in either name, which the writer keeps out of both.
            // The long name is held to it as decoded, and the short one as stored.
            if has_long_name
                && let Some(ch) = String::from_utf8_lossy(&name)
                    .chars()
                    .find(|&ch| is_reserved_name_char(ch))
            {
                deviations.record(
                    at,
                    ReadError::ReservedCharacter {
                        index,
                        field: "long",
                        code: u32::from(ch),
                    },
                )?;
            }
            if let Some((_, &byte)) =
                entry.name.iter().enumerate().find(|&(position, &byte)| {
                    super::name::is_reserved_short_byte_at(byte, position)
                })
            {
                deviations.record(
                    at,
                    ReadError::ReservedCharacter {
                        index,
                        field: "short",
                        code: u32::from(byte),
                    },
                )?;
            }

            check_times(&entry, index, at, deviations)?;

            // The two fields an entry describes its contents with, held against each other
            // where they are read. FAT has no holes, so a length is a claim about clusters and
            // a first cluster below two says there are none — and the disagreement is invisible
            // to everything downstream: the storage the node carries is the same `None` a
            // legitimately empty file has, so the scan's size-against-chain comparison has no
            // chain to make it against and a read fails much later, at the cluster it cannot
            // follow.
            let node = node_of(&entry, reader.layout.fat_type, &reader.clock, slot.at);
            if node.size != 0 && node.is_dir() {
                // A directory's length is its chain, and the field it would record one in
                // is zero (documented).
                deviations.record(
                    at,
                    ReadError::DirectoryWithSize {
                        index,
                        size: node.size,
                    },
                )?;
            } else if node.size != 0 && matches!(node.storage, Storage::None) {
                deviations.record(
                    at,
                    ReadError::SizeWithoutAllocation {
                        index,
                        size: node.size,
                    },
                )?;
            } else if let Storage::Chain(cluster) = node.storage
                && node.size == 0
                && !node.is_dir()
            {
                deviations.record(at, ReadError::AllocationWithoutSize { index, cluster })?;
            }
            if node.is_dir() && matches!(node.storage, Storage::None) {
                deviations.record(at, ReadError::DirectoryWithoutAllocation { index })?;
            }
            // Asked of the entry itself, since nothing the table holds answers it: the table
            // has entries past the last cluster's, and one marking the end of a chain there
            // makes a cluster the volume lacks read as a whole chain of one.
            let cluster = first_cluster(&entry, fat_type);
            if cluster == 1 || cluster > reader.layout.clusters + 1 {
                deviations.record(at, ReadError::FirstClusterOutOfRange { index, cluster })?;
            }

            let flow = each(
                reader,
                Entry {
                    name,
                    short_name: charset.decode(&short_name),
                    has_long_name,
                    node,
                    ill_formed: replaced,
                },
                at,
            )?;
            stopped = flow.is_break();
            Ok(flow)
        })?;
        // The chain ended at a fault, after every cluster before it was read. The directory
        // holds what those clusters hold, and the fault answers to the policy as any
        // deviation does: a strict read stops at it, and a lenient one keeps the entries.
        if let Some(fault) = fault {
            deviations.chain_fault(fault)?;
        }
        // A subdirectory whose storage ended before its second slot, read to its end. The
        // slots it has were held to the format above.
        if !is_root && !stopped {
            for index in slots..2 {
                let dot = if index == 0 { "." } else { ".." };
                deviations.record(
                    Location {
                        entry: Some(index),
                        ..Location::default()
                    },
                    ReadError::BadDotEntry {
                        detail: format!(
                            "{}the directory ends before its `{dot}` entry",
                            shown(placement.path)
                        ),
                    },
                )?;
            }
        }
        // The fifth way a run can end: the storage itself runs out, on a directory whose
        // every slot is used and whose last slots are the run. The finding sits at the
        // run's last slot, which is the last slot there was.
        if !matches!(pending.take(), LongRun::None)
            && let Some((at, index)) = last_slot
        {
            deviations.record(at, ReadError::OrphanedLongName { index })?;
        }
        Ok(())
    }

    /// Resolve `path` against the volume's own root.
    ///
    /// Components are matched exactly first and, failing that, without regard to the case of
    /// their ASCII letters — which is how every FAT driver finds a name, since the eleven-byte
    /// short name field is upper case by construction and a long name preserves a case no
    /// driver requires a caller to reproduce. A long name, and a short name read under a code
    /// page the caller named, is text and is matched without regard to the case of its other
    /// letters as well. A short name read under no code page is compared in its bytes above
    /// ASCII as they stand, because folding them would need the code page the volume does
    /// not record.
    ///
    /// A `..` component ascends to the directory the resolution descended from, staying at the
    /// root where there is nothing to ascend to — so nothing outside the volume can be named.
    /// It is an ascent rather than a lookup of the entry of that name, which a FAT
    /// subdirectory carries and this reader refuses as a name.
    ///
    /// Each directory is read only as far as the name it resolves and nothing is gathered, so
    /// [`Limits::max_walk_entries`] does not govern a lookup, and an entry past the name is
    /// not read. A name found only without regard to case reads on to the directory's end,
    /// since an exact match further on would be the one returned.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] where no component matches, [`ReadError::NotADirectory`]
    /// where the path traverses through a file, and the read errors of the directories along
    /// the way, as far as the name.
    pub fn lookup(&mut self, path: &[u8]) -> Result<Node, ReadError> {
        crate::resolve::drive(self, path, true)
    }

    // -- file contents ----------------------------------------------------------------

    /// Fill `buf` from `offset` in a regular file, returning how many bytes were placed.
    ///
    /// A short fill means the file ends there. A node that is not a regular file holds no
    /// bytes and yields none: a directory's storage is its entries, and handing those back
    /// as file contents would be a directory entry read as data.
    ///
    /// A file whose chain does not hold the length its entry records is refused under
    /// [`ReadPolicy::Strict`]. Under [`ReadPolicy::Lenient`] the bytes the volume does hold
    /// come back in their places and the rest as zeros, to the length the entry records, and
    /// the fault is one of the [`passed_deviations`](crate::FsTree::passed_deviations).
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants where the chain cannot be followed or the source ends before a
    /// cluster of it, under a strict policy, and [`ReadError::Io`] where the source fails.
    pub fn read_into(
        &mut self,
        node: &Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.passed.begin_content();
        self.fill_content(node, offset, buf)
    }

    /// [`read_into`](Self::read_into), as one part of a read of the file already begun.
    fn fill_content(
        &mut self,
        node: &Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        if node.is_dir() || node.is_volume_label() {
            return Ok(0);
        }
        let size = u64::from(node.size);
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        // A file with no chain holds none of its length, so all of it is past the chain's end.
        let start = match node.storage {
            Storage::Chain(start) => start,
            Storage::None | Storage::RootRegion => 0,
        };
        let bytes_per_cluster = self.layout.bytes_per_cluster() as usize;
        let want = buf.len().min((size - offset) as usize);
        self.hold_entry(node, offset..offset + want as u64)?;
        let mut done = 0usize;
        while done < want {
            let at = offset + done as u64;
            let index = at / bytes_per_cluster as u64;
            let within = (at % bytes_per_cluster as u64) as usize;
            let take = (bytes_per_cluster - within).min(want - done);
            let ended = match node.storage {
                Storage::Chain(_) => match self.cluster_at(start, index) {
                    Ok(Some(cluster)) => Ok(cluster),
                    Ok(None) => Err(None),
                    Err(e @ ReadError::Io { .. }) => return Err(e),
                    Err(fault) => Err(Some(fault)),
                },
                Storage::None | Storage::RootRegion => Err(None),
            };
            match ended {
                Ok(cluster) => {
                    self.hold_links(at, take as u64)?;
                    self.place_contents(node, cluster, within, &mut buf[done..done + take], at)?;
                    done += take;
                }
                // Nothing past the chain's end or a fault in it is reachable, so the rest of
                // the file is what the volume does not hold.
                Err(fault) => {
                    // The chain ran out with bytes still to come, which is the length and the
                    // allocation disagreeing. What is reported is the byte this read needed: a
                    // read from an offset lands here without walking the earlier clusters, so
                    // where exactly the chain ends is not known, only that it ends before the
                    // byte that was asked for.
                    // A file with no chain was reached through no link.
                    if matches!(node.storage, Storage::Chain(_)) {
                        self.hold_links(at, (want - done) as u64)?;
                    }
                    let fault = fault.unwrap_or(ReadError::ChainTooShort {
                        start,
                        size,
                        read: at,
                    });
                    self.pass_contents(node, fault)?;
                    buf[done..want].fill(0);
                    done = want;
                }
            }
        }
        Ok(done)
    }

    /// Fill `out` with the bytes `within` bytes into cluster `cluster`, which are those of `file`
    /// from byte `place` on, and hold what the source has of them to the ranges the reader was
    /// told are bad.
    ///
    /// The sectors those bytes are in are read, and no others: a sector of the cluster the
    /// source fails at is no fault of a read that asks for none of it, and a caller reading a
    /// cluster through a smaller buffer reads it once.
    fn place_contents(
        &mut self,
        file: &Node,
        cluster: u32,
        within: usize,
        out: &mut [u8],
        place: u64,
    ) -> Result<(), ReadError> {
        let first = self
            .layout
            .cluster_start_sector(cluster)
            .ok_or(ReadError::ClusterOutOfRange { cluster })?;
        let bytes_per_sector = self.layout.bytes_per_sector as usize;
        let skip = within % bytes_per_sector;
        // Both within one cluster, which is at most 128 sectors of 4096 bytes.
        let from = first + (within / bytes_per_sector) as u32;
        let sectors = (skip + out.len()).div_ceil(bytes_per_sector) as u32;
        let (bytes, short) = self.read_held(from, sectors)?;
        if let Some(short) = short {
            self.pass_contents(file, short)?;
        }
        let at = u64::from(first) * bytes_per_sector as u64 + within as u64;
        // What the file is given of them: the bytes the source holds from `skip` on.
        let given = bytes.len().saturating_sub(skip).min(out.len()) as u64;
        self.passed
            .hold_content(self.policy, &self.listed, at, given, place)?;
        crate::io::fill_from(out, &bytes, skip);
        Ok(())
    }

    /// [`pass`](Self::pass), for a fault in the contents of `file`.
    ///
    /// Every fault is passed, so each read of a file that meets one counts in the account. A
    /// later fault in the file the last one was met in is passed as that first one met again,
    /// which the account holds once: the file's first fault stands for the rest of its read.
    fn pass_contents(&mut self, file: &Node, fault: ReadError) -> Result<(), ReadError> {
        let fault = match &self.faulted_file {
            Some((last, first))
                if last == file && !self.policy.is_fatal(fault.anomaly().severity) =>
            {
                first.clone()
            }
            _ => fault,
        };
        self.pass(fault.clone())?;
        self.faulted_file = Some((*file, fault));
        Ok(())
    }

    /// A file's length as a whole-file read sees it: the length its directory entry records,
    /// held to [`Limits::max_file_bytes`].
    ///
    /// Every whole-file form goes through this, so the cap governs what a read hands back and
    /// what a stream into a caller's writer produces alike. Nothing accumulates in the second
    /// of those, which is exactly why it needs the cap named here: what it *writes* follows
    /// the length the image declares rather than the working memory it uses.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the length exceeds the cap.
    fn whole_file_len(&self, node: &Node) -> Result<u64, ReadError> {
        let size = u64::from(node.size);
        if size > self.limits.max_file_bytes {
            return Err(ReadError::FileTooLarge {
                size,
                limit: self.limits.max_file_bytes,
            });
        }
        Ok(size)
    }

    /// Stream a file's whole contents into `out`, returning how many bytes were written.
    ///
    /// Nothing accumulates, so a file of any size costs one cluster of working memory.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where the length exceeds [`Limits::max_file_bytes`], the
    /// errors of [`read_into`](Self::read_into), and whatever `out` returns.
    pub fn read_data_to(&mut self, node: &Node, out: impl Write) -> Result<u64, ReadError> {
        if node.is_dir() || node.is_volume_label() {
            return Ok(0);
        }
        let size = self.whole_file_len(node)?;
        let window = self.layout.bytes_per_cluster() as usize;
        self.passed.begin_content();
        crate::io::stream(size, window, out, |at, buf| {
            self.fill_content(node, at, buf)
        })
    }

    /// A file's whole contents.
    ///
    /// The buffer grows as bytes arrive rather than being sized from the length field up
    /// front, so under [`ReadPolicy::Strict`] a crafted length costs nothing beyond the bytes
    /// the volume actually holds. Under [`ReadPolicy::Lenient`] the file comes back at the
    /// length its entry records, which [`Limits::max_file_bytes`] bounds.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where the length exceeds
    /// [`Limits::max_file_bytes`], and the errors of
    /// [`read_data_to`](Self::read_data_to).
    pub fn read_data(&mut self, node: &Node) -> Result<Vec<u8>, ReadError> {
        let mut out = Vec::new();
        self.read_data_to(node, &mut out)?;
        Ok(out)
    }

    // -- walking ----------------------------------------------------------------------

    /// Every name in the tree, depth-first, a parent before its children.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if any directory along the walk cannot be read,
    /// [`ReadError::RepeatedDirectory`] under [`ReadPolicy::Strict`] if an entry names a
    /// directory the tree already reaches, and [`ReadError::WalkTooLarge`] if the tree holds
    /// more names than the bounds allow.
    pub fn walk(&mut self) -> Result<Vec<WalkEntry>, ReadError> {
        let mut out = Vec::new();
        self.walk_with::<ReadError>(|_, entry| {
            out.push(entry);
            Ok(())
        })?;
        Ok(out)
    }

    /// Walk the whole tree, handing each [`WalkEntry`] to `visit` as it is reached rather
    /// than gathering them all first.
    ///
    /// `visit` receives the reader itself, so it may read each entry's contents as it goes.
    /// The error type is the consumer's, and the walk's own [`ReadError`]s convert into it,
    /// so a consumer's failure and the volume's each reach the caller as themselves.
    ///
    /// What the walk holds is the frontier — the names reached and not yet visited — rather
    /// than the tree, so a tree far larger than memory is walked without accumulating it.
    /// The frontier answers to the same bound the walk does: the names it holds count
    /// against [`Limits::max_walk_entries`](crate::Limits::max_walk_entries) and the volume's
    /// own directory capacity as the names already visited do.
    ///
    /// # Errors
    ///
    /// Whatever `visit` returns, or the [`walk`](Self::walk) errors converted into it.
    pub fn walk_with<E: From<ReadError>>(
        &mut self,
        visit: impl FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    ) -> Result<(), E> {
        self.walk_within(None, visit)
    }

    /// [`walk_with`](Self::walk_with), over the names whose paths `part` takes in.
    fn walk_within<E: From<ReadError>>(
        &mut self,
        part: Option<&TreePart>,
        mut visit: impl FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    ) -> Result<(), E> {
        self.walk_dirs = Some(ClusterSet::new(self.layout.clusters));
        self.walk_clusters = 0;
        let walked = crate::walk::drive(self, part, |reader, placed: Placed| {
            visit(reader, placed.entry)
        });
        self.walk_dirs = None;
        walked
    }

    /// The child entries of `node` in reverse name order, so a stack pops them in order, each
    /// beside the cluster its own `..` must name.
    ///
    /// `parent` is what `node`'s `..` must name, or `None` where `node` is the root and has
    /// none. Every name here is one a directory can hold: [`parse_dir`](Self::parse_dir) is
    /// the one place an entry's bytes become a name, and it refuses the four that are not
    /// rather than handing one back for a path to be built from.
    fn walk_children(
        &mut self,
        node: &Node,
        prefix: &Rc<[u8]>,
        parent: Option<u32>,
    ) -> Result<Vec<crate::walk::Unjoined<(Node, u32)>>, ReadError> {
        let placement = match parent {
            Some(parent) => Placement::at(prefix, parent),
            None => Placement {
                parent: None,
                path: Some(prefix),
            },
        };
        let mut entries = self.walk_dir(node, placement)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let here = self.parent_mark(node);
        let mut children = Vec::new();
        for e in entries.into_iter().rev() {
            let child = crate::walk::Unjoined::below(prefix, e.name, (e.node, here))
                .map_err(|_| ReadError::PathTooLong { limit: MAX_PATH })?;
            children.push(child);
        }
        Ok(children)
    }

    /// The entries of `node`, read as one of the walk's directories: each cluster it reads
    /// joins the walk's own, which is the reader's between reads and lent for this one.
    fn walk_dir(&mut self, node: &Node, placement: Placement<'_>) -> Result<Vec<Entry>, ReadError> {
        let mut read = self.walk_dirs.take();
        let entries = self.holding(|reader, deviations| {
            reader.parse_dir(node, placement, deviations, read.as_mut())
        });
        self.walk_dirs = read;
        let entries = entries?;
        let sizes = entries.iter().map(|entry| entry.node.size);
        let (clusters, past) = self.files_past_volume(self.walk_clusters, sizes);
        self.walk_clusters = clusters;
        if let Some(past) = past {
            self.pass(past)?;
        }
        Ok(entries)
    }

    /// `reached` and the clusters files of `sizes` bytes need, and the deviation that sum is
    /// where it first passes the volume's clusters.
    fn files_past_volume(
        &self,
        reached: u64,
        sizes: impl Iterator<Item = u32>,
    ) -> (u64, Option<ReadError>) {
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster()).max(1);
        let limit = self.layout.clusters;
        let clusters = sizes.fold(reached, |sum, size| {
            sum.saturating_add(u64::from(size).div_ceil(bytes_per_cluster))
        });
        let passed = reached <= u64::from(limit) && clusters > u64::from(limit);
        (
            clusters,
            passed.then_some(ReadError::FilesPastVolume { clusters, limit }),
        )
    }

    /// What the `..` of a directory listed in `node` must name: `node`'s first cluster, or
    /// zero where `node` is the root, on FAT32 as well (documented).
    fn parent_mark(&self, node: &Node) -> u32 {
        match (node.storage, self.layout.fat32) {
            (Storage::Chain(start), Some(f)) if start == f.root_cluster => 0,
            (Storage::Chain(start), _) => start,
            (Storage::None | Storage::RootRegion, _) => 0,
        }
    }

    /// The most names the volume's own storage could hold, which bounds a walk regardless
    /// of what a caller asked for.
    ///
    /// Every name spends at least one 32-byte slot, and every slot is in the root region or
    /// in a cluster, so the volume's directory capacity is a hard ceiling that a well-formed
    /// tree can never reach.
    fn max_names(&self) -> usize {
        let root = u64::from(self.layout.root_entries);
        let data = u64::from(self.layout.clusters) * u64::from(self.layout.bytes_per_cluster())
            / DIR_ENTRY_SIZE as u64;
        usize::try_from(root.saturating_add(data)).unwrap_or(usize::MAX)
    }

    // -- verification -----------------------------------------------------------------

    /// Check every copy of the file allocation table against the first.
    ///
    /// This is what a FAT volume has instead of a checksum. Two copies of one allocation
    /// record that disagree mean at least one of them is wrong, and nothing in the volume
    /// says which — so the disagreement is the finding.
    ///
    /// A volume whose mirroring is switched off in `BPB_ExtFlags` keeps only one table live
    /// and the others are not obliged to agree, so nothing is compared and the fact is
    /// reported instead.
    ///
    /// # Errors
    ///
    /// [`ReadError::TableMismatch`] at the first entry two copies disagree about,
    /// [`ReadError::TablePaddingMismatch`] where they differ only past the last entry, and
    /// [`ReadError::Io`] where a table cannot be read.
    pub fn verify_tables(&mut self) -> Result<(), ReadError> {
        match self.table_faults()?.into_iter().next() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Every way the copies of the table disagree, in the order found.
    fn table_faults(&mut self) -> Result<Vec<ReadError>, ReadError> {
        let mut out = Vec::new();
        if self.mirroring_disabled() || self.layout.fats < 2 {
            return Ok(out);
        }
        let fat_type = self.layout.fat_type;
        let sectors = self.layout.fat_sectors;
        let bytes_per_sector = self.layout.bytes_per_sector;
        // Where the entries stop and the formatter's padding begins: one past the last byte
        // the highest cluster's entry touches. The highest cluster *number* is one past the
        // count, and on FAT12 its entry may end in the low nibble of a byte it shares — so
        // the bound is the entry's span rather than the next entry's offset, which on that
        // width is a byte short whenever the highest cluster is even.
        let highest = self.layout.clusters + 1;
        let live_bytes = table::entry_offset(fat_type, highest) + table::entry_span(fat_type);

        for copy in 1..self.layout.fats {
            let mut padding_only = false;
            let mut found = false;
            // Both tables exist: `copy` is below the count and zero always is, so the
            // placement is the layout's rather than something to fall back from.
            let (Some(first_start), Some(copy_start)) = (
                self.layout.fat_start_sector(0),
                self.layout.fat_start_sector(copy),
            ) else {
                continue;
            };
            let batch = table_batch_sectors(bytes_per_sector);
            let mut s = 0u32;
            while s < sectors {
                let count = batch.min(sectors - s);
                let a = self.read_sectors(first_start + s, count)?;
                let b = self.read_sectors(copy_start + s, count)?;
                if a == b {
                    s += count;
                    continue;
                }
                let base = u64::from(s) * u64::from(bytes_per_sector);
                let at = a
                    .iter()
                    .zip(b.iter())
                    .position(|(x, y)| x != y)
                    .expect("the batches differ") as u64
                    + base;
                if at >= live_bytes {
                    padding_only = true;
                    s += count;
                    continue;
                }
                // The cluster whose entry that byte belongs to, or on FAT12 the two that may share
                // it. The finding names whichever actually differs, so a consumer repairing by
                // cluster number repairs the entry that is wrong.
                let (candidate, last) = table::entries_at(fat_type, at);
                let mut mismatch = None;
                for cluster in candidate..=last.min(highest) {
                    let first = self.table_entry_in(0, cluster)?;
                    let other = self.table_entry_in(copy, cluster)?;
                    if first != other {
                        mismatch = Some((cluster, first, other));
                        break;
                    }
                }
                // Every bit of a differing byte belongs to one of the candidates, so one of
                // them differs. The fallback keeps the report total rather than describing a
                // case that can arise.
                let (cluster, first, other) = match mismatch {
                    Some(found) => found,
                    None => (
                        candidate,
                        self.table_entry_in(0, candidate)?,
                        self.table_entry_in(copy, candidate)?,
                    ),
                };
                out.push(ReadError::TableMismatch {
                    copy,
                    cluster,
                    first,
                    other,
                });
                found = true;
                break;
            }
            if !found && padding_only {
                out.push(ReadError::TablePaddingMismatch { copy });
            }
        }
        Ok(out)
    }

    /// The entry for `cluster` in copy `index` of the table, read without the window.
    ///
    /// The window is [`table_entry`](Self::table_entry)'s optimization for a chain walk,
    /// which reads one copy repeatedly; this reads each copy once per differing byte, so it
    /// keeps nothing. What it does keep is that function's bounds — the same ceiling on the
    /// entry, and the same refusal to read past this copy's own end — because the two are
    /// compared against each other and a value only one of them would splice together is not
    /// a disagreement between the copies.
    fn table_entry_in(&mut self, index: u32, cluster: u32) -> Result<u32, ReadError> {
        let fat_type = self.layout.fat_type;
        if cluster >= self.layout.max_table_entries() {
            return Err(ReadError::ClusterOutOfRange { cluster });
        }
        let offset = table::entry_offset(fat_type, cluster);
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let sector_in_table = u32::try_from(offset / bytes_per_sector)
            .map_err(|_| ReadError::ClusterOutOfRange { cluster })?;
        let within = (offset % bytes_per_sector) as usize;
        let first = self
            .layout
            .fat_start_sector(index)
            .ok_or(ReadError::ClusterOutOfRange { cluster })?;
        let sector = first
            .checked_add(sector_in_table)
            .ok_or(ReadError::ClusterOutOfRange { cluster })?;
        let count = self.table_window_sectors(sector_in_table, within);
        let bytes = self.read_sectors(sector, count)?;
        table::read_entry_at(fat_type, &bytes[within..], cluster)
            .ok_or(ReadError::ClusterOutOfRange { cluster })
    }

    /// Whether the parameter block says only one table is live.
    const fn mirroring_disabled(&self) -> bool {
        match self.boot.tail {
            BootSectorTail::Fat32 { params, .. } => params.ext_flags & 0x0080 != 0,
            BootSectorTail::Fat1216 { .. } => false,
        }
    }

    /// The copy of the file allocation table every chain is resolved through.
    ///
    /// `BPB_ExtFlags` bit 7 switches mirroring off; when it is set, bits 0-3 name the one
    /// copy the driver maintains and the rest are stale by design. Following a stale copy
    /// yields a different tree and different file bytes from the ones a conformant driver
    /// returns — and silently, because the mirror check is suppressed on exactly these
    /// volumes, so the disagreement that would otherwise be reported is not there to see.
    ///
    /// With mirroring on, every copy is held identical and copy 0 is as good as any. FAT12
    /// and FAT16 have no such field and always mirror.
    ///
    /// A named copy the volume does not have is incoherent, and there is nothing to resolve
    /// through a table that is not there — so copy 0 is read and [`scan`](Self::scan)
    /// reports the field. Refusing the volume outright would make a one-nibble fault
    /// unreadable where a driver still reads it.
    const fn active_fat(&self) -> u32 {
        match self.boot.tail {
            BootSectorTail::Fat32 { params, .. } if params.ext_flags & 0x0080 != 0 => {
                let index = (params.ext_flags & 0x000F) as u32;
                if index < self.layout.fats { index } else { 0 }
            }
            _ => 0,
        }
    }

    // -- the scan ---------------------------------------------------------------------

    /// Walk the whole volume, collecting every deviation from what this crate's writer
    /// emits rather than stopping at the first.
    ///
    /// The parameter block, the backup boot sector, the information sector, every copy of
    /// the file allocation table, every directory entry, every cluster chain, and the
    /// clusters that are allocated and reached by nothing. Nothing here fails: a scan
    /// describes a volume rather than accepting or refusing it, and
    /// [`ScanReport::has_fatal`] applies a policy's threshold afterwards.
    ///
    /// **Memory.** Reaching the lost-cluster question needs one bit per cluster, which is a
    /// thirty-second of one copy of the table on any volume — so a scan's working set is
    /// bounded by the volume's own geometry and is small beside the structure it is reading.
    /// The count itself is held at open to what the type addresses, so the ceiling is
    /// [`MAX_CLUSTERS_FAT32`](crate::fat::MAX_CLUSTERS_FAT32) bits — 32 MiB, against the
    /// gibibyte of table a volume that large has to carry. Everything else a scan holds is a
    /// sector, a cluster, or one directory's entries.
    /// It is of the image as it stands, whatever [`BadRanges`](crate::BadRanges) the reader was
    /// opened with, and says so in
    /// [`bad_ranges_unasked`](crate::ScanReport::bad_ranges_unasked).
    #[must_use]
    pub fn scan(&mut self) -> ScanReport {
        let report = self.unasked(Self::scan_image);
        report.leaving(&self.listed)
    }

    fn scan_image(&mut self) -> ScanReport {
        let mut findings = Findings::new(self.limits.max_findings);
        for anomaly in self.open_anomalies.clone() {
            findings.push(anomaly);
        }
        // Read again, since the open may have taken the entry from the second table where the
        // list has the first one's, and a scan is of the image as it stands.
        let (dirty, failed) = self.volume_state();
        if dirty {
            findings.push(ReadError::VolumeDirty.anomaly());
        }
        if failed {
            findings.push(ReadError::MediaFailure.anomaly());
        }
        self.scan_reserved(&mut findings);
        self.scan_label(&mut findings);
        self.scan_tables(&mut findings);
        let reached = self.scan_tree(&mut findings);
        // A scan its source failed did not look at what the failed reads held, so it cannot
        // say what nothing reaches, as a walk cut short cannot.
        let reached = reached.filter(|_| !findings.met_source_failure());
        self.scan_usage(&mut findings, reached.as_ref());
        findings.into_report(self.layout.bytes_per_sector)
    }

    /// The backup boot sector and the information sector, on the type that has them.
    fn scan_reserved(&mut self, findings: &mut Findings<Anomaly>) {
        let Some(fat32) = self.layout.fat32 else {
            return;
        };
        // `BPB_FSVer` is the version of the format. The specification defines zero alone, and
        // says a driver must not mount a volume whose version it does not know, so another
        // value is a deviation to name.
        if let BootSectorTail::Fat32 { params, .. } = self.boot.tail
            && params.version != 0
        {
            findings.push(Anomaly {
                severity: Severity::Conformance,
                category: Category::BootSector,
                location: Location::default(),
                detail: format!(
                    "BPB_FSVer is {:#06x}: zero is the only FAT32 version defined, and a \
                     driver refuses a volume whose version it does not know",
                    params.version
                ),
            });
        }
        if let Some(backup) = fat32.backup_boot_sector {
            let backup = u32::from(backup);
            match (self.read_sectors(0, 1), self.read_sectors(backup, 1)) {
                (Ok(mut primary), Ok(mut copy)) => {
                    // A driver marks the volume dirty in the primary alone, so the bit is a
                    // state rather than a difference between the copies, and is reported as
                    // one above.
                    let dirty_at = self.boot.tail.volume_offset() + 1;
                    for sector in [&mut primary, &mut copy] {
                        if let Some(byte) = sector.get_mut(dirty_at) {
                            *byte &= !VOLUME_DIRTY;
                        }
                    }
                    if primary != copy {
                        findings
                            .push(ReadError::BackupBootSectorDiffers { sector: backup }.anomaly());
                    }
                }
                (Err(e), _) | (_, Err(e)) => findings.push(e.anomaly()),
            }
        }
        // The trailing signature. The parser does not require it, since the two signatures
        // ahead of the counts say the sector is one, so a value the format does not define is
        // a remark: the field is inert. The pinned `fsck.fat` resets the sector for it
        // (observed).
        let info_sector = u32::from(fat32.fs_info_sector);
        if let Ok(bytes) = self.read_sectors(info_sector, 1)
            && let found = get_u32(&bytes, FsInfo::TRAIL_OFFSET)
            && found != FSINFO_TRAIL_SIGNATURE
        {
            findings.push(Anomaly {
                severity: Severity::Cosmetic,
                category: Category::InfoSector,
                location: Location {
                    sector: Some(info_sector),
                    ..Location::default()
                },
                detail: format!(
                    "the information sector's trailing signature is {found:#010x} where the \
                     format defines {FSINFO_TRAIL_SIGNATURE:#010x}"
                ),
            });
        }
        match self.info_sector() {
            Ok(Some(info)) => {
                // Both counts are hints a driver may leave stale, so a stale one is a
                // remark rather than a fault — but it is worth remarking on, because this
                // crate's writer leaves both accurate.
                if let Some(next) = info.next_free_cluster
                    && next >= self.layout.clusters + 2
                {
                    findings.push(Anomaly {
                        severity: Severity::Cosmetic,
                        category: Category::InfoSector,
                        location: Location {
                            sector: Some(u32::from(fat32.fs_info_sector)),
                            cluster: Some(next),
                            entry: None,
                        },
                        detail: format!(
                            "the next-free hint names cluster {next}, which this volume does \
                             not have"
                        ),
                    });
                }
            }
            Ok(None) => {}
            Err(e) => findings.push(e.anomaly()),
        }
    }

    /// The boot sector's copy of the volume label against the root directory's entry, which is
    /// the label. A root that cannot be read says nothing, and is reported where it is walked.
    fn scan_label(&mut self, findings: &mut Findings<Anomaly>) {
        let Ok((held, None)) = self.label_entry() else {
            return;
        };
        let held = held.unwrap_or(super::ondisk::VolumeInfo::NO_NAME);
        if self.boot_label() != Some(held) {
            findings.push(ReadError::LabelCopyDiffers.anomaly());
        }
    }

    /// The reserved entries of the table, and every copy against the first.
    fn scan_tables(&mut self, findings: &mut Findings<Anomaly>) {
        let fat_type = self.layout.fat_type;
        let expected_media = table::media_entry(fat_type, self.boot.media);
        let expected_tail = table::tail_entry(fat_type);
        // Entry 1's status bits are a state a driver records, reported at open, so they are
        // taken as set here and the comparison is of the rest of the entry.
        let (clean, no_error) = table::status_bits(fat_type);
        for (index, expected, state) in [
            (0u32, expected_media, 0),
            (1, expected_tail, clean | no_error),
        ] {
            match self.table_entry(index) {
                Ok(found) if found | state != expected => findings.push(
                    ReadError::BadReservedEntry {
                        index,
                        found,
                        expected,
                    }
                    .anomaly(),
                ),
                Ok(_) => {}
                Err(e) => findings.push(e.anomaly()),
            }
        }
        if self.mirroring_disabled() {
            let named = match self.boot.tail {
                BootSectorTail::Fat32 { params, .. } => u32::from(params.ext_flags & 0x000F),
                BootSectorTail::Fat1216 { .. } => 0,
            };
            findings.push(Anomaly {
                severity: Severity::Conformance,
                category: Category::AllocationTable,
                location: Location::default(),
                detail: format!(
                    "BPB_ExtFlags switches mirroring off, so only table {named} is live and \
                     the copies are not obliged to agree"
                ),
            });
            // A live copy the volume does not have leaves nothing to resolve chains
            // through. Reads fall back to copy 0, which is a different table from the one
            // the volume names, so the fault is reported at the weight of a wrong read
            // rather than as a cosmetic field.
            if named >= self.layout.fats {
                findings.push(Anomaly {
                    severity: Severity::Integrity,
                    category: Category::AllocationTable,
                    location: Location::default(),
                    detail: format!(
                        "BPB_ExtFlags names table {named} as the live one, but the volume \
                         has {} — chains are resolved through table 0 instead",
                        self.layout.fats
                    ),
                });
            }
            return;
        }
        match self.table_faults() {
            Ok(faults) => {
                for fault in faults {
                    findings.push(fault.anomaly());
                }
            }
            Err(e) => findings.push(e.anomaly()),
        }
    }

    /// Every directory and every chain, returning the clusters the tree reaches.
    ///
    /// Each name is reported by its [label](crate::walk::label), so a tree of any depth is
    /// read whole.
    ///
    /// `None` where the walk did not finish — because the findings cap was reached or a
    /// walk bound was — in which case the lost-cluster question has no answer, since every
    /// cluster the walk never got to would look unreachable. A count derived from a partial
    /// traversal reads as a fact and is not one, so it is not produced at all.
    fn scan_tree(&mut self, findings: &mut Findings<Anomaly>) -> Option<ClusterSet> {
        let mut reached = ClusterSet::new(self.layout.clusters);
        // The directories this walk has descended into, in the same set the clusters it has
        // claimed are held in: both questions are "which clusters has this been to", over the
        // volume's own cluster numbers, and a second structure over them would be a second
        // answer to keep in step.
        let mut visited = ClusterSet::new(self.layout.clusters);
        // The clusters read as directory storage, each read once however many directories'
        // chains reach it.
        let mut read = ClusterSet::new(self.layout.clusters);
        // Each directory beside what its `..` must name; the root has none to name.
        let mut queue = vec![crate::walk::Unjoined::root((self.root(), None))];
        if let Storage::Chain(start) = self.root().storage {
            visited.insert(start);
        }
        let mut names = 0usize;
        // The clusters the lengths of the files reached so far come to.
        let mut recorded = 0u64;
        let cap = self.limits.max_walk_entries.min(self.max_names());

        while let Some(pending) = queue.pop() {
            let (label, (node, parent)) = pending.into_joined();
            if findings.is_full() {
                // The tree is not fully walked, so the clusters it did not reach are not
                // evidence of anything. Saying so is the only honest answer: the
                // alternative is a lost-cluster count computed from a partial traversal,
                // which is a number that reads as a fact and is not one.
                return None;
            }
            // The node's own chain, claimed cluster by cluster so a second claim is a
            // cross-link rather than a second traversal.
            let claim = self.claim_chain(&node, &label, &mut reached, findings);
            if node.is_dir() {
                let mut deviations = OnDeviation::Collect { findings, claim };
                let placement = Placement {
                    parent,
                    path: Some(&label),
                };
                let entries =
                    match self.parse_dir(&node, placement, &mut deviations, Some(&mut read)) {
                        Ok(entries) => entries,
                        // A directory that alone holds more names than the bound allows stops
                        // the traversal for the same reason the running count below does: what
                        // was not reached is not evidence, and a lost-cluster count taken from a
                        // partial walk reads as a fact and is not one.
                        Err(e @ ReadError::WalkTooLarge { .. }) => {
                            findings.push(e.anomaly());
                            return None;
                        }
                        Err(e) => {
                            findings.push(e.anomaly());
                            continue;
                        }
                    };
                let sizes = entries.iter().map(|entry| entry.node.size);
                let (clusters, past) = self.files_past_volume(recorded, sizes);
                recorded = clusters;
                if let Some(past) = past {
                    findings.push(past.anomaly());
                }
                let here = self.parent_mark(&node);
                let prefix: Rc<[u8]> = Rc::from(label.as_slice());
                for entry in entries {
                    names += 1;
                    if names > cap {
                        findings.push(ReadError::WalkTooLarge { limit: cap }.anomaly());
                        // Likewise: a walk that stopped short reached fewer clusters than
                        // the tree owns, and every one it did not reach would be reported
                        // as allocated and unreferenced.
                        return None;
                    }
                    let descend = match entry.node.storage {
                        Storage::Chain(start) if entry.node.is_dir() => {
                            let first = visited.insert(start);
                            if !first {
                                // What a strict walk refuses the volume for, named here as
                                // that walk names it.
                                findings.push(
                                    ReadError::RepeatedDirectory { cluster: start }.anomaly(),
                                );
                            }
                            first
                        }
                        _ => false,
                    };
                    if descend || !entry.node.is_dir() {
                        queue.push(crate::walk::Unjoined::labelled(
                            &prefix,
                            entry.name,
                            (entry.node, Some(here)),
                        ));
                    }
                }
            } else if let Claim::Whole(chain_bytes) = claim
                && node.size != 0
            {
                // A file's length is a claim about its clusters, and FAT has no holes, so
                // the two disagreeing is worth saying even where every cluster reads. This
                // compares a length against a chain and so needs both: the shape with no chain
                // is `SizeWithoutAllocation`, and the shape with no length is
                // `AllocationWithoutSize`, each raised where the entry is parsed.
                let size = u64::from(node.size);
                let bpc = u64::from(self.layout.bytes_per_cluster());
                let need = size.div_ceil(bpc.max(1)) * bpc;
                if chain_bytes != need {
                    // A chain past the length is clusters the file holds and does not read: the
                    // entry and the table disagree, and the pinned `fsck.fat` truncates the
                    // chain (observed). One short of it is bytes the file does not have, which
                    // is what a read of the file refuses and so is graded as that.
                    let severity = if chain_bytes < need {
                        Severity::Structural
                    } else {
                        Severity::Integrity
                    };
                    let cluster = match node.storage {
                        Storage::Chain(start) => Some(start),
                        Storage::None | Storage::RootRegion => None,
                    };
                    findings.push(Anomaly {
                        severity,
                        category: Category::AllocationTable,
                        location: Location {
                            cluster,
                            ..Location::default()
                        },
                        detail: format!(
                            "{}: a length of {size} bytes needs {need} bytes of clusters and \
                             its chain holds {chain_bytes}",
                            crate::escape::printable(&label)
                        ),
                    });
                }
            }
        }
        Some(reached)
    }

    /// Follow one node's chain, marking each cluster reached and reporting a cluster two
    /// chains both claim. Returns what following it came to.
    fn claim_chain(
        &mut self,
        node: &Node,
        path: &[u8],
        reached: &mut ClusterSet,
        findings: &mut Findings<Anomaly>,
    ) -> Claim {
        let Storage::Chain(start) = node.storage else {
            return Claim::Absent;
        };
        // An entry beginning at a cluster the volume lacks was reported where it was parsed,
        // and there is nothing to claim.
        if start - 2 >= self.layout.clusters {
            return Claim::Ended(None);
        }
        let mut current = start;
        let mut count = 0u64;
        let mut own = ClusterSet::new(self.layout.clusters);
        loop {
            if !reached.insert(current) {
                // Whose claim is repeated decides what the finding says: a cluster this
                // walk already stepped through is the chain looping onto itself, and one
                // another walk claimed is two chains sharing storage. Blaming "another
                // chain" for a loop would send a reader hunting for a second file that
                // does not exist.
                let detail = if own.contains(current) {
                    format!(
                        "{}: the chain from cluster {start} returns to cluster {current}, \
                         and a chain that loops never ends",
                        crate::escape::printable(path)
                    )
                } else {
                    format!(
                        "{}: cluster {current} is already part of another chain",
                        crate::escape::printable(path)
                    )
                };
                findings.push(Anomaly {
                    severity: Severity::Structural,
                    category: Category::AllocationTable,
                    location: Location {
                        cluster: Some(current),
                        ..Location::default()
                    },
                    detail,
                });
                return Claim::Ended(None);
            }
            own.insert(current);
            count += 1;
            if count > u64::from(self.layout.clusters) {
                findings.push(
                    ReadError::ChainTooLong {
                        start,
                        clusters: self.layout.clusters,
                    }
                    .anomaly(),
                );
                return Claim::Ended(None);
            }
            match self.next_cluster(current) {
                Ok(Some(next)) => current = next,
                Ok(None) => break,
                Err(e) => {
                    findings.push(e.anomaly());
                    return Claim::Ended(Some(e));
                }
            }
        }
        Claim::Whole(count * u64::from(self.layout.bytes_per_cluster()))
    }

    /// Count what the table says of every cluster: free, and allocated with no chain in
    /// `reached` holding it. Without `reached`, nothing is counted lost.
    ///
    /// The table is read a batch of entries at a time. Where the source does not give a batch,
    /// its entries are read one by one, and the count stops at the first that does not read.
    fn census(&mut self, reached: Option<&ClusterSet>) -> Census {
        let fat_type = self.layout.fat_type;
        let bad = table::bad_cluster(fat_type);
        let batch = table_batch_entries(self.layout.bytes_per_sector);
        let mut census = Census {
            free: 0,
            lost: 0,
            first_lost: None,
            failed: None,
        };
        let end = self.layout.clusters + 2;
        let mut first = 2;
        while first < end {
            let count = batch.min(end - first);
            let together = self.entries_together(first, count);
            for cluster in first..first + count {
                let held = together
                    .as_deref()
                    .and_then(|bytes| entry_among(fat_type, bytes, first, cluster));
                let entry = match held.map_or_else(|| self.table_entry(cluster), Ok) {
                    Ok(entry) => entry,
                    Err(e) => {
                        census.failed = Some(e);
                        return census;
                    }
                };
                if entry == table::FREE {
                    census.free += 1;
                    continue;
                }
                if entry == bad || reached.is_none_or(|reached| reached.contains(cluster)) {
                    continue;
                }
                census.lost += 1;
                census.first_lost.get_or_insert(cluster);
            }
            first += count;
        }
        census
    }

    /// What the table says of every cluster: the ones it marks allocated that no chain
    /// reached, where `reached` is the whole tree's, and the ones it marks free, against the
    /// count the information sector keeps.
    fn scan_usage(&mut self, findings: &mut Findings<Anomaly>, reached: Option<&ClusterSet>) {
        let Census {
            free,
            lost,
            first_lost: first,
            failed,
        } = self.census(reached);
        // Neither count is whole where the census stopped. A chain followed through the same
        // sectors has reported the failure already, and so has a comparison with a second table.
        // Where the volume has one table, the sectors no chain reaches are read here alone.
        let whole = failed.is_none();
        if let Some(failure) = failed.map(|e| e.anomaly())
            && !findings.any(|met| *met == failure)
        {
            findings.push(failure);
        }
        if let Some(first) = first
            && !findings.met_source_failure()
        {
            findings.push(ReadError::LostClusters { count: lost, first }.anomaly());
        }
        // The information sector's count of free clusters, on the type that has one: a value
        // past the clusters is one no driver kept, and one that is merely out of date is a
        // hint nobody was obliged to update.
        let Ok(Some(info)) = self.info_sector() else {
            return;
        };
        let Some(stated) = info.free_clusters else {
            return;
        };
        let sector = self.layout.fat32.map(|f| u32::from(f.fs_info_sector));
        let at = Location {
            sector,
            ..Location::default()
        };
        let err = if stated > self.layout.clusters {
            ReadError::FreeCountOutOfRange {
                stated,
                clusters: self.layout.clusters,
            }
        } else if whole && stated != free {
            ReadError::FreeCountStale {
                stated,
                counted: free,
            }
        } else {
            return;
        };
        let mut anomaly = err.anomaly();
        anomaly.location = anomaly.location.or(at);
        findings.push(anomaly);
    }
}

/// What the table says of every cluster, counted once for a scan and for a volume's usage.
#[cfg_attr(test, derive(PartialEq, Debug))]
struct Census {
    /// The clusters it marks free.
    free: u32,
    /// The clusters it marks allocated that no chain the census was handed holds.
    lost: u32,
    /// The first of those.
    first_lost: Option<u32>,
    /// Where a read of the table failed, which stops the count there.
    failed: Option<ReadError>,
}

/// One 32-byte slot of a directory, with where it sits: its index within the directory, and
/// the sector holding it.
struct Slot {
    entry: DirEntry,
    index: u32,
    sector: u32,
    /// How far into the volume it is, in bytes.
    at: u64,
    /// Whether it begins with an end mark that is in listed bytes, which ends nothing.
    mark_lost: bool,
}

/// What a read of a directory's storage hands on.
type Step = crate::walk::Step<Slot, Location>;

/// Something the listing of a directory rests on, which was read from listed bytes.
type Rests = crate::walk::Rests<Location>;

/// What a run of long-name entries came to.
enum LongRun {
    /// There was none.
    None,
    /// There was one and it is not a whole name.
    Incomplete,
    /// A whole name, the checksum its entries claim to be for, and whether its slots past the
    /// name are filled the way the format fills them.
    Complete {
        units: Vec<u16>,
        checksum: u8,
        padded: bool,
    },
}

/// A run of long-name entries being assembled.
///
/// The entries sit immediately before their short entry and in reverse order, so the first
/// one a forward reader meets carries the name's last characters and is flagged as the last
/// in the sequence. Each entry after it carries the ordinal one below the entry before, down
/// to one (documented), so a run whose ordinals skip, repeat, or arrive in another order comes
/// out incomplete rather than silently reordered.
#[derive(Default)]
struct LongName {
    chunks: Vec<Option<[u16; LFN_CHARS_PER_ENTRY]>>,
    checksum: Option<u8>,
    /// The ordinal the next entry of the run carries, counting down from the last-in-sequence
    /// entry's.
    next: usize,
    broken: bool,
}

impl LongName {
    fn clear(&mut self) {
        self.chunks.clear();
        self.checksum = None;
        self.next = 0;
        self.broken = false;
    }

    /// Fold one entry into the run, answering whether a run still being assembled was
    /// discarded to start over.
    ///
    /// The last-in-sequence flag opens a new run whatever preceded it, so one arriving
    /// mid-run wipes what was in flight — slots that then belong to nothing, which is the
    /// caller's to report since only it knows where they sit.
    fn accept(&mut self, entry: &LfnEntry) -> bool {
        let ordinal = usize::from(entry.order & !LFN_LAST_ENTRY);
        let mut discarded = false;
        if entry.order & LFN_LAST_ENTRY != 0 {
            // The last in the sequence starts a new run, whatever preceded it.
            discarded = self.is_live();
            self.clear();
            if ordinal == 0 || ordinal > LFN_MAX_ENTRIES {
                self.broken = true;
                return discarded;
            }
            self.chunks = vec![None; ordinal];
            self.checksum = Some(entry.checksum);
            self.next = ordinal;
        }
        // The one ordinal the run's order allows here, which is also what holds it inside
        // the run and to one entry each.
        if ordinal == 0 || ordinal != self.next || self.checksum != Some(entry.checksum) {
            self.broken = true;
            return discarded;
        }
        self.chunks[ordinal - 1] = Some(entry.name);
        self.next = ordinal - 1;
        discarded
    }

    /// Whether a run is being assembled: entries accepted and not yet taken.
    fn is_live(&self) -> bool {
        !self.chunks.is_empty() || self.broken
    }

    fn take(&mut self) -> LongRun {
        let run = if self.chunks.is_empty() && !self.broken {
            LongRun::None
        } else if self.broken || self.chunks.iter().any(Option::is_none) {
            LongRun::Incomplete
        } else {
            let mut units = Vec::with_capacity(self.chunks.len() * LFN_CHARS_PER_ENTRY);
            for chunk in self.chunks.iter().flatten() {
                units.extend_from_slice(chunk);
            }
            // A name shorter than the entries holding it is terminated by one zero and
            // padded after it; one that fills them exactly has neither. Either value ends the
            // name, so a run padded with no zero in front of the padding does not hand the
            // padding back as characters.
            let mut padded = true;
            if let Some(end) = units.iter().position(|u| *u == 0 || *u == LFN_PADDING) {
                let after = if units[end] == 0 { end + 1 } else { end };
                padded = units[end] == 0 && units[after..].iter().all(|u| *u == LFN_PADDING);
                units.truncate(end);
            }
            match self.checksum {
                Some(checksum) => LongRun::Complete {
                    units,
                    checksum,
                    padded,
                },
                None => LongRun::Incomplete,
            }
        };
        self.clear();
        run
    }
}

/// A directory entry's bytes, for handing to the long-name parser.
///
/// A long-name entry and a short one occupy the same 32 bytes and differ only in how they
/// are read, so the short parse is undone and the bytes re-laid rather than the region being
/// read twice from the source.
fn raw_bytes(entry: &DirEntry) -> [u8; DIR_ENTRY_SIZE] {
    let mut buf = [0u8; DIR_ENTRY_SIZE];
    // The write cannot be short: the buffer is exactly the structure's size.
    let _ = entry.write_to(&mut buf);
    buf
}

/// Bit of a directory entry's byte 12 meaning the eight-character base is lower case.
const NT_LOWER_BASE: u8 = 0x08;

/// Bit of a directory entry's byte 12 meaning the three-character extension is lower case.
const NT_LOWER_EXT: u8 = 0x10;

/// The eleven-byte name field as a name: padding trimmed, the dot restored, the substituted
/// leading byte put back, and the case flags at byte 12 applied.
///
/// **The case flags are honoured here and never written.** Byte 12 is reserved by the
/// format's own specification, which says an implementation must never look at it, and
/// implementations take it at its word — Linux honours it under two of its four
/// `shortname=` settings and ignores it under the other two, and a minimal firmware driver
/// skips it entirely. So a name carried only there is `readme.txt` on one mount and
/// `README.TXT` on another, which is why this crate's writer gives every such name a
/// long-name run instead. Reading is the opposite call for the opposite reason: understanding
/// what somebody else wrote costs nothing, and a volume that used the flags meant the name
/// the flags describe.
///
/// A byte above ASCII folds where `charset` names the page the name was written in and the
/// page holds the lower case of its character, as [`ShortNameCharset::lower`] gives it. The
/// volume records no page, so under [`Verbatim`](ShortNameCharset::Verbatim) such a byte has
/// no character and no case, and stays as it is.
fn render_short(name: &[u8; 11], case_flags: u8, charset: ShortNameCharset) -> Vec<u8> {
    let fold = |bytes: &mut Vec<u8>, lower: bool| {
        if lower {
            for byte in bytes {
                *byte = charset.lower(*byte);
            }
        }
    };
    let mut base = name[..8].to_vec();
    while base.last() == Some(&b' ') {
        base.pop();
    }
    if base.first() == Some(&NAME_LEADING_E5) {
        base[0] = NAME_DELETED;
    }
    fold(&mut base, case_flags & NT_LOWER_BASE != 0);
    let mut ext = name[8..].to_vec();
    while ext.last() == Some(&b' ') {
        ext.pop();
    }
    fold(&mut ext, case_flags & NT_LOWER_EXT != 0);
    if ext.is_empty() {
        base
    } else {
        base.push(b'.');
        base.extend_from_slice(&ext);
        base
    }
}

/// The volume label an eleven-byte name field holds.
///
/// Three things separate this from the field's plain padding rule
/// ([`unpadded`](crate::fat::ondisk::unpadded)), which is why it is its own function rather
/// than a call to that one. A label has no dot and no extension, so the eleven bytes are one
/// field rather than a base and a three-byte tail. A NUL is trimmed here as well as a space,
/// so a field padded with either hands back the same label; the root's entry is still held to
/// the bytes a label may hold, and a NUL in it is
/// [`LabelForbiddenByte`](ReadError::LabelForbiddenByte), which the pinned `fsck.fat` calls
/// invalid as well (observed). And the leading-byte substitution is undone.
fn volume_label(name: &[u8; 11]) -> Vec<u8> {
    let mut end = name.len();
    while end > 0 && (name[end - 1] == b' ' || name[end - 1] == 0) {
        end -= 1;
    }
    let mut out = name[..end].to_vec();
    // The substitution a leading `0xE5` takes on disk, undone. `0xE5` in the first byte is
    // the deleted marker, so a name really beginning with it is stored as `0x05` — and a
    // label read back without undoing that is one byte different from the label that was
    // set. The short-name renderer does this; a label bypasses it, since a label is one
    // eleven-byte field rather than a base and an extension.
    if out.first() == Some(&NAME_LEADING_E5) {
        out[0] = 0xE5;
    }
    out
}

/// UTF-16 code units as UTF-8 bytes, and whether any unit stood for no character.
///
/// A unit with no partner is replaced rather than refused, so a tree carrying one is still
/// enumerable; the caller raises the deviation.
fn decode_utf16(units: &[u16]) -> (Vec<u8>, bool) {
    let mut ill_formed = false;
    let text: String = char::decode_utf16(units.iter().copied())
        .map(|r| {
            r.unwrap_or_else(|_| {
                ill_formed = true;
                char::REPLACEMENT_CHARACTER
            })
        })
        .collect();
    (text.into_bytes(), ill_formed)
}

/// Judge the three times a directory entry records, each against the range the encoding
/// defines for its fields.
///
/// A read hands back the instant the arithmetic reaches, which is what every driver does and
/// what [`DosTimestamp::decode`] documents deferring. This is the site it defers to: month
/// zero, day 31 of February, a twenty-fifth hour and a hundredths byte past 199 are each a
/// field no encoder produces and an image may carry.
///
/// The write time is the one the format requires. The creation and access times are optional,
/// and a wholly zero field is how the format records that an implementation did not keep them
/// — so a zero field is passed over rather than reported as the month-zero date it spells.
/// Nothing short of the whole field counts: a zero date beside a time that is not zero is a
/// field that was written, and written wrongly.
///
/// The access field is a date and no time, and the write field has no hundredths byte, so each
/// is judged with zero in place of what the format does not give it.
fn check_times(
    entry: &DirEntry,
    index: u32,
    at: Location,
    deviations: &mut OnDeviation<'_>,
) -> Result<(), ReadError> {
    let optional = [
        (
            "creation time",
            DosTimestamp {
                date: entry.create_date,
                time: entry.create_time,
                tenth: entry.create_time_tenth,
            },
        ),
        (
            "access time",
            DosTimestamp {
                date: entry.access_date,
                time: 0,
                tenth: 0,
            },
        ),
    ];
    for (field, stamp) in optional {
        if stamp != DosTimestamp::default() && !stamp.is_well_formed() {
            deviations.record(at, ReadError::MalformedTimestamp { index, field })?;
        }
    }
    let write = DosTimestamp {
        date: entry.write_date,
        time: entry.write_time,
        tenth: 0,
    };
    let field = "modification time";
    if write == DosTimestamp::default() {
        deviations.record(at, ReadError::UnsetTimestamp { index, field })?;
    } else if !write.is_well_formed() {
        deviations.record(at, ReadError::MalformedTimestamp { index, field })?;
    }
    Ok(())
}

/// Whether an entry with these attributes is a volume label: the volume-label attribute,
/// and neither the long-name combination nor the directory attribute.
///
/// The one definition both [`Reader::volume_label`] and a directory read hold an entry to.
/// The pinned `fsck.fat` and `mlabel` take an entry carrying the directory attribute as well
/// for no label (observed).
fn is_volume_label(attributes: DirAttributes) -> bool {
    attributes.contains(DirAttributes::VOLUME_ID)
        && !attributes.is_long_name()
        && !attributes.contains(DirAttributes::DIRECTORY)
}

/// `name` folded to the one case a driver compares it in.
///
/// `text` is whether the name is text: a long name, which the format stores as UTF-16, or a
/// short name read under the code page a caller named. Text folds as the writer's does,
/// through `fat/name.rs`'s `folded`, so two names that fold alike here are a pair the writer
/// refuses. A short name read under no code page is bytes whose letters above ASCII the volume
/// does not say, and folds in its ASCII letters alone.
fn fold_key(name: &[u8], text: bool) -> Vec<u8> {
    match super::name::folded(name) {
        Some(folded) if text => folded.into_bytes(),
        _ => name.to_ascii_lowercase(),
    }
}

/// The kinds of spelling an entry answers to beside its name as stored, the one taken first
/// lowest: its short name, its name in another case, and its short name in another case.
const ALIAS: u8 = 1;
const FOLDED: u8 = 2;
const FOLDED_ALIAS: u8 = 3;

/// `name` in the one case it is compared in, marked with whether that is a text's folding: a
/// text and the bytes of a short name fold by rules of their own, so neither is held for the
/// other.
fn folded_key(kind: u8, name: &[u8], text: bool) -> Key {
    let mut key = fold_key(name, text);
    key.push(u8::from(text));
    (kind, key)
}

/// What `entry` answers to beside its name as stored. `decoded` is whether short names are read
/// under a code page.
fn answers_to(entry: &Entry, decoded: bool) -> Vec<Key> {
    let text = entry.has_long_name || decoded;
    let mut keys = vec![folded_key(FOLDED, &entry.name, text)];
    if entry.short_name != entry.name || text != decoded {
        keys.push((ALIAS, entry.short_name.clone()));
        keys.push(folded_key(FOLDED_ALIAS, &entry.short_name, decoded));
    }
    keys
}

/// What an entry that `name` finds may answer to.
fn asked_by(name: &[u8]) -> Vec<Key> {
    let mut keys = vec![(AS_STORED, name.to_vec()), (ALIAS, name.to_vec())];
    for kind in [FOLDED, FOLDED_ALIAS] {
        keys.extend([true, false].map(|text| folded_key(kind, name, text)));
    }
    keys
}

/// The names a driver finds `entry` by, each folded as it compares them: its name, and its
/// short name where that is a second one. `decoded` is whether short names are read under a
/// code page. A long name read with a replacement character stands for units the text does not
/// hold, so it is not a key: it is neither held against the others nor held for them.
fn lookup_keys(entry: &Entry, decoded: bool) -> Vec<Vec<u8>> {
    let short = fold_key(&entry.short_name, decoded);
    if entry.ill_formed {
        return vec![short];
    }
    let name = fold_key(&entry.name, entry.has_long_name || decoded);
    if short == name {
        vec![name]
    } else {
        vec![name, short]
    }
}

/// The first cluster a directory entry names.
fn first_cluster(entry: &DirEntry, fat_type: FatType) -> u32 {
    // The high half of the first cluster number is not part of it on FAT12 and FAT16, where
    // a driver of that era left whatever it liked in those two bytes. Joining them there
    // would read that as an address.
    match fat_type {
        FatType::Fat32 => {
            (u32::from(entry.first_cluster_hi) << 16) | u32::from(entry.first_cluster_lo)
        }
        FatType::Fat12 | FatType::Fat16 => u32::from(entry.first_cluster_lo),
    }
}

/// The node a directory entry describes, its times read by `clock`.
fn node_of(entry: &DirEntry, fat_type: FatType, clock: &WriterClock, at: u64) -> Node {
    let first = first_cluster(entry, fat_type);
    let create = Some(DosTimestamp {
        date: entry.create_date,
        time: entry.create_time,
        tenth: entry.create_time_tenth,
    })
    .filter(|stamp| *stamp != DosTimestamp::default())
    .map(|stamp| clock.instant(stamp));
    // A date and no time of day, so what a change of the clock does to its midnight leaves
    // nothing in doubt that the field states.
    let access = (entry.access_date != 0).then(|| {
        clock.instant(DosTimestamp {
            date: entry.access_date,
            time: 0,
            tenth: 0,
        })
    });
    let (modify, modify_doubt) = clock.instant(DosTimestamp {
        date: entry.write_date,
        time: entry.write_time,
        tenth: 0,
    });
    Node {
        storage: if first < 2 {
            Storage::None
        } else {
            Storage::Chain(first)
        },
        attributes: entry.attributes,
        size: entry.size,
        times: Some(Times {
            create: create.map(|(at, _)| at),
            access: access.map(|(at, _)| at),
            modify,
            create_doubt: create.and_then(|(_, doubt)| doubt),
            modify_doubt,
        }),
        entry_at: Some(at),
    }
}

/// The FAT family's implementation of the crate's extraction surface.
///
/// The node handle is [`Node`], which the walk already read, so a sink that stats and then
/// reads a file costs no second lookup of it.
impl<R: Read + Seek> FsTree for Reader<R> {
    type Node = Node;

    fn family(&self) -> Family {
        Family::Fat
    }

    fn max_file_bytes(&self) -> u64 {
        self.limits.max_file_bytes
    }

    fn content_unit(&self) -> u64 {
        u64::from(self.layout.bytes_per_sector)
    }

    fn passed_deviations(&self) -> &PassedDeviations {
        &self.passed
    }

    fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
        crate::tree::read_on_past(self.policy, &mut self.passed, error)
    }

    fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, TreeEntry<Node>) -> Result<(), E>,
    {
        // The root has no name, so the walk does not reach it. Yielding it first under the
        // empty path is what lets a sink apply the root's own metadata without a second way
        // of asking for it — even though on this family there is none to apply, which the
        // stat says by naming everything it filled in.
        let root = self.root();
        visit(self, TreeEntry::new(Vec::new(), NodeKind::Directory, root))?;

        let part = self.part.clone();
        self.walk_within::<WalkFail<E>>(part.as_ref(), |reader, entry| {
            let kind = node_kind(&entry.node);
            // No `shared`: the format has no second name for a node, so two paths are
            // always two nodes.
            visit(reader, TreeEntry::new(entry.path, kind, entry.node)).map_err(WalkFail::Visitor)
        })
        .map_err(WalkFail::into_caller)
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    fn stat(&mut self, node: &Node, synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        // A FAT volume's whole record of a node is a read-only bit and two times, which is
        // exFAT's too — so what a read of one invents has a single home, beside the one that
        // says what a write of one loses.
        Ok(Attributes::from_read_only_bit(
            synthesis,
            node.is_dir(),
            node.attributes.contains(DirAttributes::READ_ONLY),
            node.times.map(|t| (t.access, t.modify, t.create)),
        )
        .with_doubts(
            node.times
                .map_or([None; 3], |t| [None, t.modify_doubt, t.create_doubt]),
        ))
    }

    fn read_bytes(&mut self, node: &Node, offset: u64, buf: &mut [u8]) -> Result<usize, TreeError> {
        Ok(Reader::read_into(self, node, offset, buf)?)
    }

    fn link_target(&mut self, _node: &Node) -> Result<Vec<u8>, TreeError> {
        // The format has no symbolic links, so no node a walk yields is one and this is
        // reached only by a caller that did not look at the kind it was handed.
        Err(TreeError::Malformed {
            family: Family::Fat,
            detail: "a FAT volume holds no symbolic links".to_string(),
        })
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<Node>, TreeError> {
        let node = self.lookup(path).map_err(|e| match e {
            ReadError::NotFound { .. } | ReadError::NotADirectory { .. } => {
                TreeError::not_found(Family::Fat, path)
            }
            other => TreeError::from(other),
        })?;
        Ok(Child::new(
            crate::tree::last_name(path),
            node_kind(&node),
            node,
        ))
    }

    fn list(&mut self, dir: &Node) -> Result<Vec<Child<Node>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Fat));
        }
        let entries = self.read_dir(dir)?.into_iter().map(|e| (e.name, e.node));
        Ok(crate::tree::listed(Family::Fat, self.policy, entries)?
            .into_iter()
            .map(|(name, node)| Child::new(name, node_kind(&node), node))
            .collect())
    }

    fn child(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Child<Node>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Fat));
        }
        let found = self.find_held(dir, name)?;
        Ok(found.map(|(name, node)| Child::new(name, node_kind(&node), node)))
    }

    /// In clusters: the volume's cluster count, and the clusters its table marks free. The
    /// information sector's free count is a hint a driver need not keep, so it is not read.
    fn usage(&mut self) -> Result<Usage, TreeError> {
        // Every cluster has an entry the count rests on.
        let met: Vec<BadRange> = self.listed_links(2, self.layout.clusters).collect();
        let at = Location {
            sector: self.layout.fat_start_sector(self.active_fat()),
            ..Location::default()
        };
        self.hold_table(&met, at, "")?;
        let census = self.census(None);
        if let Some(e) = census.failed {
            return Err(e.into());
        }
        Ok(Usage::new(
            u64::from(self.layout.bytes_per_cluster()),
            u64::from(self.layout.clusters),
            u64::from(census.free),
        ))
    }
}

/// What a node is, in the shared frame's words: the one projection a walk, a lookup and a
/// listing all go through. A FAT node is a directory or a file and nothing else.
fn node_kind(node: &Node) -> NodeKind {
    if node.is_dir() {
        NodeKind::Directory
    } else {
        NodeKind::File {
            size: u64::from(node.size),
        }
    }
}

/// The shared walk failure over this family's read error.
type WalkFail<E> = crate::tree::WalkFail<ReadError, E>;

/// What makes `?` on a [`ReadError`] work inside a walk through the shared surface. Written
/// per family because a blanket implementation would collide with the reflexive one.
impl<E> From<ReadError> for WalkFail<E> {
    fn from(err: ReadError) -> Self {
        WalkFail::Read(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeletedRun;
    use crate::fat::{
        BootCode, ClusterSize, DiskGeometry, FatTypeRequest, FormatOptions, Image, MEDIA_REMOVABLE,
        PlanRequest, ReservedSectors, VolumeLabel, format,
    };
    use crate::path::canonical_parts;
    use crate::source::{Metadata, TreeBuilder};
    use std::io::Cursor;

    /// The instant every fixture stamps with: 2015-03-14T09:26:52Z, on a two-second boundary
    /// so that nothing under test is also exercising the hundredths field.
    const TIME: Timestamp = Timestamp::from_secs(1_426_325_212);

    fn options() -> FormatOptions {
        FormatOptions::new(0x1234_abcd, TIME)
    }

    /// A tree holding every naming shape the writer distinguishes.
    fn tree() -> TreeBuilder {
        let m = |mode| Metadata::new(mode, TIME);
        TreeBuilder::new()
            .directory(b"/EFI".to_vec(), m(0o755))
            .directory(b"/EFI/BOOT".to_vec(), m(0o755))
            // Already its own short name: the writer gives it no long-name run.
            .file(
                b"/EFI/BOOT/BOOTX64.EFI".to_vec(),
                b"MZ\x90\x00".to_vec(),
                m(0o644),
            )
            // Lower case, so it needs one.
            .file(b"/readme.txt".to_vec(), b"hello\n".to_vec(), m(0o644))
            // Long enough to be shortened, and a second that shortens alike so the tail
            // numbering is exercised.
            .file(
                b"/a-long-file-name.text".to_vec(),
                vec![b'x'; 5000],
                m(0o644),
            )
            .file(
                b"/a-long-file-name-two.text".to_vec(),
                b"two".to_vec(),
                m(0o644),
            )
            // Owning no cluster at all.
            .file(b"/empty".to_vec(), Vec::new(), m(0o444))
    }

    /// A populated volume of `mib` mebibytes at the given type.
    fn image(mib: u64, request: FatTypeRequest) -> Image {
        let opts = options()
            .label(VolumeLabel::new("FERROSYS").expect("label"))
            .plan(PlanRequest::new(0).fat_type(request));
        format(tree(), mib << 20, opts).expect("format")
    }

    /// The three types, each on a volume large enough to reach it.
    fn each_type() -> [(FatType, Image); 3] {
        [
            (
                FatType::Fat12,
                image(2, FatTypeRequest::Exactly(FatType::Fat12)),
            ),
            (
                FatType::Fat16,
                image(64, FatTypeRequest::Exactly(FatType::Fat16)),
            ),
            (
                FatType::Fat32,
                image(512, FatTypeRequest::Exactly(FatType::Fat32)),
            ),
        ]
    }

    fn reader(image: &Image) -> Reader<Cursor<&[u8]>> {
        Reader::open(Cursor::new(image.as_bytes())).expect("open")
    }

    /// The byte offset of sector `n`.
    fn at(layout: &FatLayout, sector: u32) -> usize {
        sector as usize * layout.bytes_per_sector as usize
    }

    #[test]
    fn a_table_read_never_reaches_past_the_copy_it_is_in() {
        // The copies are laid end to end, so one sector past the live table is the *next*
        // copy's first entry. Reading it would splice that byte onto a FAT12 entry that
        // straddles the boundary, and the value would belong to neither copy. Both ways of
        // reading an entry — the chain walk's window and the mirror comparison — take the
        // rule from here, which is what makes them agree on every entry they both reach.
        for (fat_type, image) in each_type() {
            let r = reader(&image);
            let last = r.layout.fat_sectors - 1;
            let end = r.layout.bytes_per_sector as usize;
            assert_eq!(
                r.table_window_sectors(last, end - 1),
                1,
                "the copy's last sector has no next sector of its own"
            );
            // Only a FAT12 entry is in two sectors, and only from a sector's last byte.
            let width = table::entry_span(fat_type) as usize;
            assert_eq!(r.table_window_sectors(0, end - width), 1);
            if fat_type == FatType::Fat12 {
                assert_eq!(r.table_window_sectors(0, end - 1), 2);
            }
            // A sector index past the table entirely — which no bounded caller produces —
            // still asks for no second sector.
            assert_eq!(r.table_window_sectors(u32::MAX, end - 1), 1);
        }
    }

    #[test]
    fn a_count_of_the_table_read_together_is_the_count_of_each_entry() {
        for (fat_type, image) in each_type() {
            let layout = reader(&image).layout;
            let table = at(&layout, layout.reserved_sectors);
            let len = at(&layout, layout.fat_sectors);
            let mut bytes = image.as_bytes().to_vec();
            // Entries of every kind past the ones the writer laid down first, and three volumes:
            // one whole, and two the source ends inside the table of, where a FAT12 entry is in
            // the sectors on both sides.
            for (n, byte) in bytes[table + 64..table + len].iter_mut().enumerate() {
                *byte = (n as u32).wrapping_mul(0x9e37_79b1).to_be_bytes()[0] & 0x5f;
            }
            for held in [bytes.len(), table + 512, table + (len / 1024).max(2) * 512] {
                let mut r = Reader::open_with(
                    Cursor::new(&bytes[..held]),
                    &OpenOptions::new().policy(ReadPolicy::Lenient),
                )
                .expect("open");
                let reached = ClusterSet::new(r.layout.clusters);
                let counted = r.census(Some(&reached));
                let mut each = Census {
                    free: 0,
                    lost: 0,
                    first_lost: None,
                    failed: None,
                };
                for cluster in 2..r.layout.clusters + 2 {
                    match r.table_entry(cluster) {
                        Ok(table::FREE) => each.free += 1,
                        Ok(entry) if entry == table::bad_cluster(fat_type) => {}
                        Ok(_) => {
                            each.lost += 1;
                            each.first_lost.get_or_insert(cluster);
                        }
                        Err(e) => {
                            each.failed = Some(e);
                            break;
                        }
                    }
                }
                assert_eq!(counted.failed.is_some(), held < bytes.len(), "{fat_type:?}");
                assert_eq!(counted, each, "{fat_type:?}, {held} bytes held");
                assert!(counted.lost > 0 && counted.free > 0, "{fat_type:?}");
            }
        }
    }

    #[test]
    fn the_layout_read_back_is_the_layout_planned() {
        // The planner's output and the reader's recovery are two derivations of one thing
        // from disjoint inputs — a request on one side and the bytes on the other — so their
        // agreeing is what says the boot sector records the whole geometry.
        for (what, image) in each_type() {
            let r = reader(&image);
            assert_eq!(r.layout(), image.layout(), "{what}");
            assert_eq!(r.fat_type(), what);
        }
    }

    #[test]
    fn every_name_the_writer_placed_reads_back() {
        for (what, image) in each_type() {
            let mut r = reader(&image);
            let mut paths: Vec<Vec<u8>> = r
                .walk()
                .expect("walk")
                .into_iter()
                .map(|e| e.path)
                .collect();
            paths.sort();
            let expected: Vec<&[u8]> = vec![
                b"/EFI",
                b"/EFI/BOOT",
                b"/EFI/BOOT/BOOTX64.EFI",
                b"/a-long-file-name-two.text",
                b"/a-long-file-name.text",
                b"/empty",
                b"/readme.txt",
            ];
            let got: Vec<&[u8]> = paths.iter().map(Vec::as_slice).collect();
            assert_eq!(got, expected, "{what}");
        }
    }

    #[test]
    fn every_file_reads_back_byte_for_byte() {
        for (what, image) in each_type() {
            let mut r = reader(&image);
            for (path, expected) in [
                (&b"/EFI/BOOT/BOOTX64.EFI"[..], b"MZ\x90\x00".to_vec()),
                (b"/readme.txt", b"hello\n".to_vec()),
                (b"/a-long-file-name.text", vec![b'x'; 5000]),
                (b"/a-long-file-name-two.text", b"two".to_vec()),
                (b"/empty", Vec::new()),
            ] {
                let node = r.lookup(path).unwrap_or_else(|e| {
                    panic!("{what}: {} not found: {e}", String::from_utf8_lossy(path))
                });
                assert_eq!(u64::from(node.size), expected.len() as u64, "{what}");
                assert_eq!(
                    r.read_data(&node).expect("read"),
                    expected,
                    "{what}: {}",
                    String::from_utf8_lossy(path)
                );
            }
        }
    }

    #[test]
    fn a_multi_cluster_file_reads_the_same_whole_as_it_does_in_pieces() {
        // The chain cursor is what makes a sequential read one pass rather than one per
        // call, and a cursor that resumed at the wrong index would show up here and nowhere
        // else: the whole-file path and the piecewise path would disagree.
        for (what, image) in each_type() {
            let mut r = reader(&image);
            let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
            let whole = r.read_data(&node).expect("whole");
            for chunk in [1usize, 7, 512, 4096] {
                let mut pieces = Vec::new();
                let mut buf = vec![0u8; chunk];
                let mut offset = 0u64;
                loop {
                    let got = r.read_into(&node, offset, &mut buf).expect("piece");
                    if got == 0 {
                        break;
                    }
                    pieces.extend_from_slice(&buf[..got]);
                    offset += got as u64;
                }
                assert_eq!(pieces, whole, "{what}: in {chunk}-byte pieces");
            }
            // And backwards, which the cursor cannot resume from and must restart for.
            let mut buf = [0u8; 16];
            for start in (0..whole.len()).step_by(997).rev() {
                let got = r
                    .read_into(&node, start as u64, &mut buf)
                    .expect("backwards");
                assert_eq!(&buf[..got], &whole[start..start + got], "{what}");
            }
        }
    }

    #[test]
    fn a_lookup_takes_for_one_name_what_the_directory_holds_to_be_one() {
        // A long name is text, and matches in any case of its letters, as the writer and a scan
        // take two of them for one. The volume is written with one of each pair, and the other
        // is how a lookup spells it.
        let m = Metadata::new(0o644, TIME);
        let names = [
            ("Café.txt", "CAFÉ.TXT"),
            ("Straße Ω", "STRAßE ω"),
            ("ПРИВЕТ.md", "привет.MD"),
            // A letter above ASCII whose other case is an ASCII one: the Kelvin sign.
            ("\u{212a}elvin.dat", "kelvin.DAT"),
        ];
        let mut source = TreeBuilder::new();
        for (held, _) in names {
            source = source.file(format!("/{held}"), held.as_bytes().to_vec(), m);
        }
        let image = format(source, 16 << 20, options()).expect("format");
        let mut r = reader(&image);
        for (held, other) in names {
            for spelled in [held, other] {
                let node = r
                    .lookup(format!("/{spelled}").as_bytes())
                    .unwrap_or_else(|e| panic!("{spelled}: {e}"));
                assert_eq!(r.read_data(&node).expect("its bytes"), held.as_bytes());
                // And a pair a lookup takes for one is a pair the writer refuses.
                if spelled != held {
                    let pair = TreeBuilder::new()
                        .file(format!("/{held}"), b"1".to_vec(), m)
                        .file(format!("/{other}"), b"2".to_vec(), m);
                    assert!(
                        format(pair, 16 << 20, options()).is_err(),
                        "{held}, {other}"
                    );
                }
            }
        }
        // Another letter is another name.
        assert!(matches!(
            r.lookup("/Cafe.txt".as_bytes()),
            Err(ReadError::NotFound { .. })
        ));
    }

    /// Hold the names gathered of `/D` to a read of it, for each of `asked`.
    fn hold_gathered_to_read(image: &[u8], charset: ShortNameCharset, asked: &[&[u8]]) {
        let options = OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .charset(charset);
        let mut r = Reader::open_with(Cursor::new(image), &options).expect("open");
        let dir = r.lookup(b"/D").expect("the directory");
        for name in asked {
            let read = r.find_stored(&dir, name).expect("a read");
            let gathered = r.find_held(&dir, name).expect("what was gathered");
            assert_eq!(gathered, read, "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn a_directorys_gathered_names_answer_as_a_read_of_it_does() {
        let m = Metadata::new(0o644, TIME);
        let mut source = TreeBuilder::new().directory("/D", Metadata::new(0o755, TIME));
        let names = [
            "XXA.TXT",
            "A long name.text",
            "A long name too.text",
            "Caf\u{e9}.txt",
            "\u{212a}elvin.dat",
            "zzz.Bin",
        ];
        for (i, name) in names.iter().enumerate() {
            source = source.file(format!("/D/{name}"), vec![b'x'; i + 1], m);
        }
        let image = format(source, 16 << 20, options())
            .expect("format")
            .into_bytes();
        // The image with the short name `from` made `to`, and the slots of the long name before
        // it, where it has one, given the checksum of the name it is beside.
        let renamed = |from: &[u8; 11], to: &[u8]| {
            let mut image = image.clone();
            let at = image.windows(11).position(|w| w == from).expect("an entry");
            image[at..at + to.len()].copy_from_slice(to);
            let sum = DirEntry::read_from(&image[at..at + DIR_ENTRY_SIZE])
                .expect("an entry")
                .lfn_checksum();
            let mut slot = at - DIR_ENTRY_SIZE;
            while image[slot + 11] == 0x0f {
                image[slot + 13] = sum;
                slot -= DIR_ENTRY_SIZE;
            }
            image
        };
        let images = [
            image.clone(),
            // A short name with bytes above ASCII, which are each case of one letter in UTF-8.
            renamed(b"XXA     TXT", "\u{c9}".as_bytes()),
            renamed(b"XXA     TXT", "\u{e9}".as_bytes()),
            // A short name that is another entry's, and one that is another's long name in
            // another case, which no driver writes.
            renamed(b"ALONGN~2TEX", b"ALONGN~1TEX"),
            renamed(b"ALONGN~1TEX", b"ZZZ     BIN"),
        ];

        let spelled: &[&[u8]] = &[
            b"A long name.text",
            b"a LONG name.TEXT",
            b"A long name too.text",
            b"ALONGN~1.TEX",
            b"alongn~1.tex",
            b"ALONGN~2.TEX",
            "Caf\u{e9}.txt".as_bytes(),
            "CAF\u{c9}.TXT".as_bytes(),
            b"Cafe.txt",
            b"kelvin.dat",
            b"KELVIN.DAT",
            b"zzz.Bin",
            b"ZZZ.BIN",
            b"zzz.bin",
            b"\xc3\x89A.TXT",
            b"\xc3\x89a.txt",
            b"\xc3\xa9A.TXT",
            "\u{251c}\u{eb}A.TXT".as_bytes(),
            "\u{251c}\u{cb}a.txt".as_bytes(),
            b"absent",
            b"",
            b"\xff",
        ];
        for image in &images {
            for charset in [ShortNameCharset::Verbatim, ShortNameCharset::Cp437] {
                hold_gathered_to_read(image, charset, spelled);
            }
        }
    }

    #[test]
    fn a_directory_of_more_names_than_are_gathered_answers_for_them_all() {
        let m = Metadata::new(0o644, TIME);
        let mut source = TreeBuilder::new().directory("/D", Metadata::new(0o755, TIME));
        let names: Vec<_> = (0..100).map(|i| format!("Name number {i}.dat")).collect();
        for name in &names {
            source = source.file(format!("/D/{name}"), b"x".to_vec(), m);
        }
        let image = format(source, 16 << 20, options()).expect("format");
        let upper: Vec<_> = names.iter().map(|name| name.to_uppercase()).collect();
        let mut asked: Vec<_> = names.iter().chain(&upper).map(|n| n.as_bytes()).collect();
        asked.push(b"Name number 100.dat");
        hold_gathered_to_read(image.as_bytes(), ShortNameCharset::Verbatim, &asked);
        let mut r = reader(&image);
        let dir = r.lookup(b"/D").expect("the directory");
        for name in asked.iter().take(200) {
            assert!(r.find_held(&dir, name).expect("a name").is_some());
        }
    }

    #[test]
    fn a_short_name_read_under_no_code_page_matches_in_its_ascii_letters_alone() {
        // A short name above ASCII with no long one beside it. Its bytes are `É.TXT` in the
        // encoding this test happens to spell it in and something else in a code page, and the
        // volume says neither, so nothing but its ASCII letters has another case.
        let m = Metadata::new(0o644, TIME);
        let source = TreeBuilder::new()
            .file("/XXA.TXT", b"held".to_vec(), m)
            .file("/YYA.TXT", b"also".to_vec(), m);
        let mut image = format(source, 16 << 20, options())
            .expect("format")
            .into_bytes();
        let at = image
            .windows(11)
            .position(|w| w == b"XXA     TXT")
            .expect("its entry");
        image[at..at + 2].copy_from_slice("É".as_bytes());
        let open = |charset: ShortNameCharset| {
            let options = OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .charset(charset);
            Reader::open_with(Cursor::new(image.as_slice()), &options).expect("open")
        };
        let mut verbatim = open(ShortNameCharset::Verbatim);
        for (spelled, found) in [
            (&b"/\xc3\x89A.TXT"[..], true),
            (b"/\xc3\x89a.txt", true),
            // `é`, were the two bytes UTF-8.
            (b"/\xc3\xa9A.TXT", false),
        ] {
            assert_eq!(verbatim.lookup(spelled).is_ok(), found, "{spelled:x?}");
        }
        // And a name that would be its other case is another name, which a scan says no more
        // of: two of them in one directory are two entries a lookup tells apart.
        let at = image
            .windows(11)
            .position(|w| w == b"YYA     TXT")
            .expect("its entry");
        let mut pair = image.clone();
        pair[at..at + 2].copy_from_slice("é".as_bytes());
        let options = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut r = Reader::open_with(Cursor::new(pair.as_slice()), &options).expect("open");
        assert!(r.lookup(b"/\xc3\xa9A.TXT").is_ok());
        for anomaly in r.scan().anomalies() {
            assert_eq!(
                anomaly.severity,
                Severity::Conformance,
                "the bytes above ASCII, and nothing else: {}",
                anomaly.detail
            );
        }

        // Under a page, it is the text the page says, in either case of every letter: 0xC3 and
        // 0x89 are `├` and `ë` in code page 437.
        let mut named = open(ShortNameCharset::Cp437);
        for spelled in ["/├ëA.TXT", "/├Ëa.txt"] {
            assert!(named.lookup(spelled.as_bytes()).is_ok(), "{spelled}");
        }
        assert!(named.lookup(b"/\xc3\x89A.TXT").is_err());
    }

    #[test]
    fn a_short_name_is_kept_beside_the_name_and_says_whether_a_long_one_was_used() {
        // The case-byte decision observed from the reading side: a name that is already its
        // own short name has no long-name run, and one that is not does. A writer that used
        // the reserved case byte instead would show `has_long_name` false for `readme.txt`.
        for (what, image) in each_type() {
            let mut r = reader(&image);
            let root = r.root();
            let entries = r.read_dir(&root).expect("read the root");
            let by_name = |n: &[u8]| {
                entries
                    .iter()
                    .find(|e| e.name == n)
                    .unwrap_or_else(|| panic!("{what}: {} absent", String::from_utf8_lossy(n)))
            };
            let readme = by_name(b"readme.txt");
            assert!(readme.has_long_name, "{what}");
            assert_eq!(readme.short_name, b"README.TXT", "{what}");

            // The two that shorten alike take different short names, and the reader sees
            // both of them.
            let one = by_name(b"a-long-file-name.text");
            let two = by_name(b"a-long-file-name-two.text");
            assert_ne!(one.short_name, two.short_name, "{what}");

            let efi = r.lookup(b"/EFI/BOOT").expect("lookup");
            let boot = r.read_dir(&efi).expect("read");
            let payload = boot
                .iter()
                .find(|e| e.name == b"BOOTX64.EFI")
                .expect("entry");
            assert!(
                !payload.has_long_name,
                "{what}: a name that is its own short name took a long-name run"
            );
            assert_eq!(payload.short_name, b"BOOTX64.EFI");
        }
    }

    #[test]
    fn a_name_is_found_by_its_short_alias_as_well_as_by_its_long_name() {
        // The 8.3 alias is a name the volume holds for an entry, and the one a short-name
        // consumer knows it by: a listing shows it, so a lookup must reach it, through a
        // directory reached by its own alias as well as through a file. Exactly and folded
        // alike, as a long name is.
        let m = |mode| Metadata::new(mode, TIME);
        let source = TreeBuilder::new()
            .directory(b"/Long directory name".to_vec(), m(0o755))
            .file(
                b"/Long directory name/Long filename.txt".to_vec(),
                b"alias contents".to_vec(),
                m(0o644),
            );
        for request in [FatType::Fat12, FatType::Fat16, FatType::Fat32] {
            let mib = match request {
                FatType::Fat12 => 2,
                FatType::Fat16 => 64,
                FatType::Fat32 => 512,
            };
            let opts =
                options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(request)));
            let image = format(source.clone(), mib << 20, opts).expect("format");
            let mut r = reader(&image);
            let root = r.root();
            let dir = r
                .read_dir(&root)
                .expect("read the root")
                .into_iter()
                .find(|e| e.name == b"Long directory name")
                .expect("the directory");
            let inner = r.read_dir(&dir.node).expect("read the directory");
            let file = inner
                .iter()
                .find(|e| e.name == b"Long filename.txt")
                .expect("the file");
            assert!(dir.has_long_name && file.has_long_name, "{request:?}");
            assert_ne!(file.short_name, file.name, "{request:?}");

            let by_long = r
                .lookup(b"/Long directory name/Long filename.txt")
                .expect("the long names resolve");
            let alias = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("ASCII");
            let (dir_alias, file_alias) = (alias(&dir.short_name), alias(&file.short_name));
            for path in [
                format!("/{dir_alias}/{file_alias}"),
                format!(
                    "/{}/{}",
                    dir_alias.to_lowercase(),
                    file_alias.to_lowercase()
                ),
                format!("/Long directory name/{file_alias}"),
                format!("/{dir_alias}/Long filename.txt"),
            ] {
                let found = r
                    .lookup(path.as_bytes())
                    .unwrap_or_else(|e| panic!("{request:?}: {path} does not resolve: {e}"));
                assert_eq!(found, by_long, "{request:?}: {path}");
                assert_eq!(
                    r.read_data(&found).expect("read"),
                    b"alias contents",
                    "{request:?}: {path}"
                );
            }
        }
    }

    #[test]
    fn the_case_flags_are_honoured_on_reading_and_never_written() {
        // The writer leaves byte 12 zero on every entry, so nothing in an image this crate
        // wrote depends on it.
        for (what, image) in each_type() {
            let mut r = reader(&image);
            let root = r.root();
            r.for_each_slot::<ReadError>(&root, None, |_, step| {
                let Step::Slot(slot) = step else {
                    unreachable!("nothing is listed")
                };
                assert_eq!(
                    slot.entry.case_flags, 0,
                    "{what}: the writer set a reserved case flag"
                );
                Ok(ControlFlow::Continue(()))
            })
            .expect("raw");
        }
        // And read back, the flags mean what Windows means by them.
        let verbatim = ShortNameCharset::Verbatim;
        let render = |name: &[u8; 11], flags| render_short(name, flags, verbatim);
        assert_eq!(render(b"README  TXT", 0), b"README.TXT");
        assert_eq!(render(b"README  TXT", NT_LOWER_BASE), b"readme.TXT");
        assert_eq!(render(b"README  TXT", NT_LOWER_EXT), b"README.txt");
        assert_eq!(
            render(b"README  TXT", NT_LOWER_BASE | NT_LOWER_EXT),
            b"readme.txt"
        );
        // A byte above ASCII has no case without the code page the volume does not record,
        // so folding leaves it alone.
        assert_eq!(
            render(b"CAF\xE9    TXT", NT_LOWER_BASE),
            b"caf\xE9.TXT".to_vec(),
            "the flag names the base alone, and the byte above ASCII has no case"
        );
    }

    #[test]
    fn a_short_name_above_ascii_folds_to_its_lower_case_in_the_page_named() {
        // `\x90` is `É` in code page 437 and `\x82` is `é`; in code page 866 `\x90` is `Р` and
        // `\xE0` is `р`.
        let cafe = *b"CAF\x90    \x90XT";
        let both = NT_LOWER_BASE | NT_LOWER_EXT;
        assert_eq!(
            render_short(&cafe, both, ShortNameCharset::Cp437),
            b"caf\x82.\x82xt".to_vec()
        );
        assert_eq!(
            render_short(&cafe, NT_LOWER_BASE, ShortNameCharset::Cp437),
            b"caf\x82.\x90XT".to_vec(),
            "the flag names the base alone"
        );
        assert_eq!(
            render_short(&cafe, both, ShortNameCharset::Cp866),
            b"caf\xE0.\xE0xt".to_vec()
        );
        assert_eq!(
            render_short(&cafe, both, ShortNameCharset::Verbatim),
            b"caf\x90.\x90xt".to_vec()
        );
        // A character with no lower case in the page stays as it is: a lower-case letter, a
        // symbol, and a capital whose lower case is not one character that is its partner.
        let cp437 = ShortNameCharset::Cp437;
        for byte in [0x82, 0x9C, 0xE1, 0xB0] {
            assert_eq!(cp437.lower(byte), byte, "{byte:#x}");
        }
        static DOTTED: [char; 128] = {
            let mut table = ['\u{FFFD}'; 128];
            table[0] = '\u{130}';
            table[1] = 'i';
            table[2] = '\u{212A}';
            table
        };
        let dotted = ShortNameCharset::Custom(&DOTTED);
        assert_eq!(dotted.lower(0x80), 0x80, "the dotted capital I");
        assert_eq!(dotted.lower(0x82), 0x82, "the Kelvin sign");
        // And every pair in the built-in pages folds to a byte whose character is its lower
        // case, and only a capital folds.
        for charset in [
            ShortNameCharset::Cp437,
            ShortNameCharset::Cp850,
            ShortNameCharset::Cp852,
            ShortNameCharset::Cp865,
            ShortNameCharset::Cp866,
        ] {
            let table = charset.table().expect("a page");
            for byte in 0x80..=0xFFu8 {
                let lower = charset.lower(byte);
                if lower != byte {
                    let (from, to) = (table[byte as usize - 0x80], table[lower as usize - 0x80]);
                    assert!(from.is_uppercase(), "{charset:?} {byte:#x}");
                    assert_eq!(from.to_lowercase().collect::<String>(), to.to_string());
                }
            }
        }
    }

    #[test]
    fn a_name_with_no_extension_keeps_no_dot() {
        let render = |name: &[u8; 11]| render_short(name, 0, ShortNameCharset::Verbatim);
        assert_eq!(render(b"EMPTY      "), b"EMPTY");
        assert_eq!(render(b"A       B  "), b"A.B");
        // The substituted leading byte is put back: a name that genuinely begins 0xE5 is
        // stored as 0x05 so it is not read as a deleted slot.
        assert_eq!(render(b"\x05BC        "), b"\xE5BC".to_vec());
    }

    #[test]
    fn the_volume_label_comes_from_the_root_entry() {
        for (what, image) in each_type() {
            let mut r = reader(&image);
            assert_eq!(
                r.volume_label().expect("label"),
                Some(b"FERROSYS".to_vec()),
                "{what}"
            );
            // And it is not among the names the tree yields: it is not a file.
            let root = r.root();
            let names: Vec<Vec<u8>> = r
                .read_dir(&root)
                .expect("read")
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert!(!names.contains(&b"FERROSYS".to_vec()), "{what}");
        }
    }

    #[test]
    fn a_boot_sector_without_its_extended_signature_states_no_label() {
        // A volume with no label entry answers from the boot sector's field, which is there
        // where the extended signature says so. Without the signature the eleven bytes at
        // that offset are the sector's own, boot code on a volume old enough to lack them.
        let image = format(
            tree(),
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        let mut bytes = image.into_bytes();
        // The FAT12 and FAT16 tail: the signature at 38, the label at 43.
        assert_eq!(bytes[38], crate::fat::ondisk::EXTENDED_BOOT_SIGNATURE);
        bytes[43..54].copy_from_slice(b"BOOT CODE  ");
        let label = |bytes: &[u8]| {
            Reader::open(Cursor::new(bytes))
                .expect("open")
                .volume_label()
                .expect("a label read")
        };
        assert_eq!(label(&bytes), Some(b"BOOT CODE".to_vec()));
        bytes[38] = 0;
        assert_eq!(label(&bytes), None);
    }

    #[test]
    fn a_long_name_whose_entries_are_out_of_order_is_not_reassembled() {
        // A name of three long-name entries, which sit before its short entry counting down:
        // the third and last-flagged, the second, the first. The second and first are
        // exchanged. Every entry is still present and carries the right checksum, so placing
        // each by its ordinal would rebuild the name from a run the format does not write;
        // the run is named and the entry answers to its short name.
        let long = "a name of thirty characters.txt";
        assert_eq!(long.encode_utf16().count().div_ceil(13), 3);
        let m = |mode| Metadata::new(mode, TIME);
        let image = format(
            TreeBuilder::new().file(format!("/{long}").into_bytes(), b"x".to_vec(), m(0o644)),
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        let short = entry_of(&image, b"ANAMEO~1TXT");
        let mut bytes = image.into_bytes();
        let (second, first) = (short - 2 * DIR_ENTRY_SIZE, short - DIR_ENTRY_SIZE);
        assert_eq!((bytes[second], bytes[first]), (2, 1), "the run counts down");
        let (head, tail) = bytes.split_at_mut(first);
        head[second..second + DIR_ENTRY_SIZE].swap_with_slice(&mut tail[..DIR_ENTRY_SIZE]);

        let (strict, report) = walked_and_scanned(&bytes);
        let err = strict.expect_err("a strict walk refuses it");
        assert!(matches!(err, ReadError::OrphanedLongName { .. }), "{err:?}");
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == err.to_string()),
            "{}",
            report.to_report().to_table()
        );
        let names: Vec<Vec<u8>> = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open")
        .walk()
        .expect("a lenient walk")
        .into_iter()
        .map(|e| e.path)
        .collect();
        assert_eq!(names, vec![b"/ANAMEO~1.TXT".to_vec()]);
    }

    #[test]
    fn an_access_date_of_zero_is_a_date_not_kept() {
        // Zero is how the format records a date not kept, as it is for the creation field: it
        // is no date in the format's own range. So the node has no access time, and what the
        // shared surface reports for one is the modification time, marked invented.
        use crate::tree::FsTree;
        let (_, image) = each_type().into_iter().next().expect("a type");
        let mut bytes = image.as_bytes().to_vec();
        // `BOOTX64 EFI`, its own short name, and its access date the word at 18 of the entry.
        let at = bytes
            .windows(11)
            .position(|w| w == b"BOOTX64 EFI")
            .expect("the entry");
        bytes[at + 18..at + 20].fill(0);
        let mut r = Reader::open(Cursor::new(&bytes[..])).expect("open");
        let node = r.lookup(b"/EFI/BOOT/BOOTX64.EFI").expect("the file");
        let times = node.times.expect("an entry's times");
        assert_eq!(times.access, None);
        let stat = r.stat(&node, &Synthesis::new()).expect("its attributes");
        assert!(
            stat.synthesized
                .contains(&crate::fidelity::Property::AccessTime)
        );
        assert_eq!(stat.meta.atime, stat.meta.mtime);
    }

    #[test]
    fn a_label_holding_a_byte_above_ascii_is_held_to_the_question_a_short_name_is() {
        // The label entry's field patched to hold two bytes above ASCII, as a label written
        // in an OEM code page does. With no code page named the bytes have no reading, which
        // a strict walk stops at and a scan names; with one named they are read under it and
        // remarked on.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut bytes = image.as_bytes().to_vec();
        let at = bytes
            .windows(12)
            .position(|w| w == b"FERROSYS   \x08")
            .expect("the label entry");
        bytes[at..at + 2].copy_from_slice(&[0x8E, 0x99]);

        let (strict, report) = walked_and_scanned(&bytes);
        let err = strict.expect_err("a strict walk refuses it");
        assert!(
            matches!(err, ReadError::UninterpretedLabel { byte: 0x8E, .. }),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("the volume label at entry"),
            "{err}"
        );
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == err.to_string() && a.severity == Severity::Conformance),
            "{}",
            report.to_report().to_table()
        );

        let mut named = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().charset(ShortNameCharset::Cp850),
        )
        .expect("open");
        assert_eq!(
            named.walk().expect("a strict walk under a code page").len(),
            7
        );
        assert_eq!(
            named.volume_label().expect("a label read"),
            Some("\u{c4}\u{d6}RROSYS".as_bytes().to_vec())
        );
        let report = named.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .all(|a| a.severity == Severity::Cosmetic)
        );
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("read as code page cp850")),
            "{}",
            report.to_report().to_table()
        );
    }

    #[test]
    fn a_label_entry_of_spaces_is_no_label_and_one_led_by_a_space_is_reported() {
        for (what, image) in each_type() {
            let bytes = image.as_bytes().to_vec();
            // The root's label entry: the name the writer gave it, then the label attribute.
            let at = bytes
                .windows(12)
                .position(|w| w == b"FERROSYS   \x08")
                .expect("the label entry");
            let mut led = bytes.clone();
            led[at..at + 11].copy_from_slice(b" FERROSYS  ");
            let mut r = Reader::open_with(
                Cursor::new(&led[..]),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open");
            assert!(
                r.scan()
                    .anomalies()
                    .iter()
                    .any(|a| a.detail.contains("beginning with a space")),
                "{what}"
            );
            let mut blank = bytes;
            blank[at..at + 11].fill(b' ');
            let mut r = Reader::open_with(
                Cursor::new(&blank[..]),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open");
            assert_eq!(r.volume_label().expect("a label read"), None, "{what}");
        }
    }

    #[test]
    fn a_strict_scan_of_a_volume_this_crate_wrote_is_clean() {
        // The line the severities are drawn against: a strict read accepts everything the
        // writer emits, so a scan of one finds nothing at all.
        for (what, image) in each_type() {
            let mut r = reader(&image);
            let report = r.scan();
            assert!(report.is_clean(), "{what}: {:#?}", report.anomalies());
            assert!(!report.has_fatal(ReadPolicy::Strict), "{what}");
            r.verify_tables()
                .unwrap_or_else(|e| panic!("{what}: the tables disagree: {e}"));
        }
    }

    #[test]
    fn a_strict_read_accepts_every_volume_the_writer_produces_at_every_option() {
        // The same line, over the half of the writer's input the geometry sweeps do not
        // reach. `PlanRequest` decides where the bytes go; `FormatOptions` decides what a
        // dozen of them say — and a field the writer accepts but the reader's parameter-block
        // gate refuses breaks the round trip exactly as surely as a misplaced cluster would.
        // So every field is varied here, one at a time, across all three types.
        /// One departure from the default options, and what to call it in a failure.
        type Variant = (&'static str, Box<dyn Fn(FormatOptions) -> FormatOptions>);

        let long_code = vec![0x90u8; BootCode::MAX_BYTES_FAT32];
        let mut variants: Vec<Variant> = vec![
            ("default", Box::new(|o: FormatOptions| o)),
            (
                "unlabelled",
                Box::new(|mut o: FormatOptions| {
                    o.label = None;
                    o
                }),
            ),
            (
                "oem name",
                Box::new(|mut o: FormatOptions| {
                    o.oem_name = *b"MSWIN4.1";
                    o
                }),
            ),
            (
                "hidden sectors",
                Box::new(|mut o: FormatOptions| {
                    o.hidden_sectors = 2048;
                    o
                }),
            ),
            (
                "disk geometry",
                Box::new(|o: FormatOptions| {
                    let most = std::num::NonZeroU16::MAX;
                    o.disk_geometry(DiskGeometry::Exactly {
                        sectors_per_track: most,
                        heads: most,
                    })
                }),
            ),
            (
                "volume id",
                Box::new(|mut o: FormatOptions| {
                    o.volume_id = 0;
                    o
                }),
            ),
            (
                "earliest time",
                Box::new(|mut o: FormatOptions| {
                    o.time = Timestamp::from_secs(DosTimestamp::SECS_MIN);
                    o
                }),
            ),
            (
                "latest time",
                Box::new(|mut o: FormatOptions| {
                    o.time = Timestamp::from_secs(DosTimestamp::SECS_MAX);
                    o
                }),
            ),
            (
                "boot code",
                Box::new(move |o: FormatOptions| {
                    o.boot_code(BootCode::new(&long_code).expect("boot code"))
                }),
            ),
        ];
        // The sweep's own completeness check, and the reason this test can claim "every
        // field" rather than "the fields someone listed". `FormatOptions` is destructured
        // field by field, so a field added to it stops this test compiling until someone
        // decides what varies it. Without that, a matrix is exhaustive only over the axes
        // it was written with — which is how a sweep over the sector size, the table count,
        // the type, the cluster size and the label certified a round trip it did not test,
        // because `media` was the one field nobody had thought to move.
        //
        // Bindings are discarded: it is the exhaustiveness the compiler checks, not the
        // values.
        let FormatOptions {
            // Each varied above, by the variant named for it.
            label: _,
            oem_name: _,
            hidden_sectors: _,
            disk_geometry: _,
            volume_id: _,
            time: _,
            media: _,
            boot_code: _,
            // Varied by the type loop below, and exhaustively by the geometry sweeps in
            // tests/fat_oracle.rs, which compare against the pinned oracle rather than
            // against this crate's own reader.
            plan: _,
            // Neither reaches a byte this reader gates on. `accepted_loss` decides whether
            // a format *fails* over a property FAT cannot hold, so a volume that exists at
            // all was written with a setting that permitted it; `synthesis` names what an
            // owner and a mode read back as, which the format does not record and no parse
            // consults. A tree carrying something lossy is the subject of the fidelity
            // tests, not of the parameter block's round trip.
            accepted_loss: _,
            synthesis: _,
        } = options();

        // Every media descriptor the format defines: the writer refuses the rest, and the
        // reader accepts exactly these.
        for media in (0xF8u8..=0xFF).chain([MEDIA_REMOVABLE]) {
            variants.push((
                "media",
                Box::new(move |mut o: FormatOptions| {
                    o.media = media;
                    o
                }),
            ));
        }

        for (what, mib) in [
            (FatType::Fat12, 2u64),
            (FatType::Fat16, 64),
            (FatType::Fat32, 512),
        ] {
            for (name, vary) in &variants {
                let base = options()
                    .label(VolumeLabel::new("FERROSYS").expect("label"))
                    .plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(what)));
                let image = format(tree(), mib << 20, vary(base))
                    .unwrap_or_else(|e| panic!("{what} / {name}: format: {e}"));
                let mut r = Reader::open(Cursor::new(image.as_bytes()))
                    .unwrap_or_else(|e| panic!("{what} / {name}: a strict open: {e}"));
                assert_eq!(r.layout(), image.layout(), "{what} / {name}");
                let report = r.scan();
                assert!(
                    report.is_clean(),
                    "{what} / {name}: {:#?}",
                    report.anomalies()
                );
            }
        }
    }

    #[test]
    fn an_undersized_fat32_is_read_as_the_fat32_it_is_laid_out_as() {
        // The opt-in small FAT32 volume: below the format's own cluster minimum, written on
        // request. This crate emits it, so a strict read must accept it.
        let opts = options().plan(
            PlanRequest::new(0)
                .cluster_size(ClusterSize::Sectors(1))
                .reserved_sectors(ReservedSectors::Count(32))
                .fat_type(FatTypeRequest::UndersizedFat32),
        );
        let image = format(TreeBuilder::new(), 8 << 20, opts).expect("format");
        let mut r = Reader::open(Cursor::new(image.as_bytes())).expect("a strict open");
        assert_eq!(r.fat_type(), FatType::Fat32);
        assert!(r.layout().clusters < crate::fat::MIN_CLUSTERS_FAT32);
        let report = r.scan();
        assert!(report.is_clean(), "{:#?}", report.anomalies());
    }

    #[test]
    fn the_reader_opens_exactly_what_detection_claims() {
        // Both go through one derivation, so there is no image detection names and the
        // reader refuses, and none it calls unrecognized that the reader opens.
        for (_, image) in each_type() {
            let bytes = image.as_bytes();
            assert!(matches!(
                crate::detect(Cursor::new(bytes)),
                Ok(crate::Filesystem::Fat(_))
            ));
            assert!(Reader::open(Cursor::new(bytes)).is_ok());
        }
        // And a master boot record, which ends in the same two bytes a FAT volume does.
        let mut mbr = vec![0u8; 1 << 20];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        assert!(crate::detect(Cursor::new(&mbr)).is_err());
        assert!(matches!(
            Reader::open(Cursor::new(&mbr)),
            Err(ReadError::BadBootSector { .. })
        ));
    }

    #[test]
    fn a_volume_inside_a_larger_image_reads_at_its_own_offset() {
        const BASE: u64 = 1 << 20;
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut disk = vec![0u8; BASE as usize];
        disk.extend_from_slice(image.as_bytes());
        // Nothing at the start of the disk, and the volume where it was put.
        assert!(Reader::open(Cursor::new(&disk)).is_err());
        let mut r = Reader::open_with(Cursor::new(&disk), &OpenOptions::new().base(BASE))
            .expect("open at the partition's start");
        assert_eq!(r.layout(), image.layout());
        assert_eq!(r.walk().expect("walk").len(), 7);
    }

    #[test]
    fn a_volume_longer_than_its_region_is_refused_strictly_and_read_leniently() {
        // The same volume, with a neighbour's bytes after it on the disk.
        const BASE: u64 = 1 << 20;
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let len = image.as_bytes().len() as u64;
        let mut disk = vec![0u8; BASE as usize];
        disk.extend_from_slice(image.as_bytes());
        disk.extend(vec![0xee; 1 << 20]);
        // A partition a byte short of the volume: the parameter block counts one sector more
        // than the source holds whole. A strict open refuses it. A lenient one reads every
        // sector the source does hold as it is, says it went past the source's end, and the
        // tree is the tree; the scan says how far short the source is. Without the partition's
        // end, the neighbour's bytes would make up the difference and nothing would be said.
        let sectors = image.layout().total_sectors;
        let short = ReadError::SourceTooShort {
            sectors,
            held: sectors - 1,
        };
        let cut = OpenOptions::new().base(BASE).len(len - 1);
        let err = Reader::open_with(Cursor::new(&disk), &cut)
            .map(drop)
            .expect_err("a strict open refuses it");
        assert_eq!(err, short);
        let mut r = Reader::open_with(Cursor::new(&disk), &cut.policy(ReadPolicy::Lenient))
            .expect("a lenient open reads on");
        assert!(
            r.passed_deviations()
                .findings()
                .iter()
                .any(|f| f.detail == short.to_string()),
            "{:#?}",
            r.passed_deviations().findings()
        );
        assert_eq!(r.walk().expect("walk").len(), 7);
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == short.to_string() && a.severity == Severity::Structural),
            "{}",
            report.to_report().to_table()
        );
        // The partition that holds it whole, and the disk with no partition named.
        for options in [
            OpenOptions::new().base(BASE).len(len),
            OpenOptions::new().base(BASE),
        ] {
            let mut r = Reader::open_with(Cursor::new(&disk), &options).expect("open");
            assert_eq!(r.walk().expect("walk").len(), 7);
            assert!(r.scan().is_clean());
        }
    }

    #[test]
    fn a_lookup_finds_a_name_however_its_letters_are_cased() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = reader(&image);
        // Two rules meet in these spellings, and they are separate. A repeated separator and a
        // `.` element inside a path carry no meaning to *any* path in this crate, so a volume
        // passes over them because it splits through the shared rule rather than because this
        // reader reimplemented it — asserted here against `canonical_key`, so a splitter that
        // drifted would make a model key an entry at a path this reader could no longer
        // reach. The case of the letters is FAT's own business, which is why the shared key
        // does not fold it and this assertion uppercases before comparing.
        for path in [
            &b"/EFI/BOOT/BOOTX64.EFI"[..],
            b"/efi/boot/bootx64.efi",
            b"/EFI/boot/BootX64.efi",
            b"//EFI//BOOT//BOOTX64.EFI",
            b"/./EFI/BOOT/BOOTX64.EFI",
            b"/EFI/BOOT/./BOOTX64.EFI",
            b"EFI/BOOT/BOOTX64.EFI",
        ] {
            let node = r
                .lookup(path)
                .unwrap_or_else(|e| panic!("{}: {e}", String::from_utf8_lossy(path)));
            assert_eq!(node.size, 4);
            assert_eq!(
                crate::path::canonical_key(path).to_ascii_uppercase(),
                b"EFI/BOOT/BOOTX64.EFI",
                "{}: one path to a model as well as to a lookup",
                String::from_utf8_lossy(path)
            );
        }
        // At the end of one, either asks for a directory.
        for (path, directory) in [
            (&b"/efi/boot/"[..], true),
            (b"/efi/boot/.", true),
            (b"/EFI/BOOT/BOOTX64.EFI/", false),
            (b"/EFI/BOOT/BOOTX64.EFI/.", false),
        ] {
            let answer = r.lookup(path);
            assert!(
                matches!(
                    (&answer, directory),
                    (Ok(_), true) | (Err(ReadError::NotADirectory { .. }), false)
                ),
                "{}: {answer:?}",
                String::from_utf8_lossy(path)
            );
        }
        assert!(matches!(
            r.lookup(b"/EFI/BOOT/NOPE"),
            Err(ReadError::NotFound { .. })
        ));
        assert!(matches!(
            r.lookup(b"/readme.txt/deeper"),
            Err(ReadError::NotADirectory { .. })
        ));
    }

    #[test]
    fn a_parent_component_ascends_though_no_entry_of_that_name_is_ever_handed_back() {
        // This family is where the two questions the one spelling asks came apart. A FAT
        // subdirectory genuinely stores `.` and `..` entries, and none of them reaches a
        // caller: the format's own are identified by their short-name field and filtered
        // there, and a long name spelling either is refused as a name. So there is no entry
        // an ascent could be a lookup of, and it has to be the descent walked back.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = reader(&image);
        let boot = r.lookup(b"/EFI/BOOT").expect("lookup");
        let listed = r.read_dir(&boot).expect("read the subdirectory");
        // Asked through the shared rule rather than by spelling the two names again, so a
        // clause added to what no path component may carry reaches this assertion too.
        assert!(
            !listed
                .iter()
                .any(|e| is_hostile_component(&e.name) || is_hostile_component(&e.short_name)),
            "a name no path component may carry reached a caller: {:?}",
            listed.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
        // The volume stores them all the same, which is what makes the filtering the claim
        // rather than an accident of this fixture.
        assert_eq!(listed.len(), 1);

        // And the component resolves, through a directory whose listing has nothing of that
        // name in it.
        let want = r.lookup(b"/EFI/BOOT/BOOTX64.EFI").expect("lookup");
        assert_eq!(
            r.lookup(b"/EFI/BOOT/../BOOT/BOOTX64.EFI")
                .map(|node| node.storage),
            Ok(want.storage)
        );
        assert_eq!(
            r.lookup(b"/EFI/..").map(|n| n.storage),
            Ok(r.root().storage)
        );
    }

    #[test]
    fn a_directory_holds_no_bytes_and_yields_none() {
        // A directory's storage is its entries, and handing those back as file contents
        // would be a directory entry read as data.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = reader(&image);
        let dir = r.lookup(b"/EFI").expect("lookup");
        assert!(dir.is_dir());
        assert_eq!(r.read_data(&dir).expect("read"), Vec::<u8>::new());
        let mut buf = [0u8; 32];
        assert_eq!(r.read_into(&dir, 0, &mut buf).expect("read"), 0);
    }

    #[test]
    fn the_read_limit_refuses_rather_than_shortening() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = Reader::open_with(
            Cursor::new(image.as_bytes()),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(1024)),
        )
        .expect("open");
        let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
        assert!(matches!(
            r.read_data(&node),
            Err(ReadError::FileTooLarge {
                size: 5000,
                limit: 1024
            })
        ));
        // A stream into a caller's own writer answers to it too, and it has to: nothing
        // accumulates there, so the memory it costs says nothing about the bytes it
        // produces — and an extraction's `--cat` is exactly that stream.
        assert!(matches!(
            r.read_data_to(&node, std::io::sink()),
            Err(ReadError::FileTooLarge {
                size: 5000,
                limit: 1024
            })
        ));
        // A read into a caller's own buffer is bounded by the buffer and says how much of
        // it was filled, so a partial read stays representable.
        let mut buf = [0u8; 64];
        assert_eq!(r.read_into(&node, 0, &mut buf).expect("read"), 64);
    }

    #[test]
    fn a_time_the_encoding_does_not_define_is_named_where_the_entry_is_read() {
        // `DosTimestamp::decode` reports the instant the arithmetic reaches and says a scan
        // is what judges it. This is that scan, and it is the write time that is judged
        // unconditionally: the format requires it, where the creation and access times are
        // optional and a wholly zero field is how it records that they were not kept.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let entry = entry_of(&image, b"EMPTY      ");

        // Day 31 of February, which is a date the calendar does not have and the arithmetic
        // reads as the third of March.
        let mut bytes = image.as_bytes().to_vec();
        let odd = ((2035u16 - 1980) << 9) | (2 << 5) | 31;
        bytes[entry + 24..entry + 26].copy_from_slice(&odd.to_le_bytes());
        let err = Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect_err("a strict read refuses it");
        assert!(
            matches!(
                err,
                ReadError::MalformedTimestamp {
                    field: "modification time",
                    ..
                }
            ),
            "{err}"
        );

        // The creation time zeroed whole, which is the format recording that nothing kept
        // it — so it is passed over rather than reported as the month-zero date it spells.
        let mut bytes = image.as_bytes().to_vec();
        bytes[entry + 13] = 0;
        bytes[entry + 14..entry + 18].copy_from_slice(&0u32.to_le_bytes());
        Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect("a field the format calls optional and absent stops no read");

        // Nothing short of the whole field is that record: a zero date beside a time that is
        // not zero is a field that was written, and written wrongly.
        let mut bytes = image.as_bytes().to_vec();
        bytes[entry + 16..entry + 18].copy_from_slice(&0u16.to_le_bytes());
        let err = Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect_err("a strict read refuses it");
        assert!(
            matches!(
                err,
                ReadError::MalformedTimestamp {
                    field: "creation time",
                    ..
                }
            ),
            "{err}"
        );

        // The modification time zeroed whole: the field of a volume written where no clock
        // ran, which the pinned `fsck.fat` accepts (observed). A strict read goes on, and a
        // scan remarks that the field was never set.
        let mut bytes = image.as_bytes().to_vec();
        bytes[entry + 22..entry + 26].copy_from_slice(&0u32.to_le_bytes());
        let (strict, report) = walked_and_scanned(&bytes);
        strict.expect("a field never set stops no read");
        let unset = ReadError::UnsetTimestamp {
            index: 0,
            field: "modification time",
        };
        let said: Vec<&Anomaly> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.ends_with("is zero, which records no time"))
            .collect();
        assert_eq!(said.len(), 1, "{}", report.to_report().to_table());
        assert_eq!(said[0].severity, unset.anomaly().severity);
        assert_eq!(said[0].severity, Severity::Cosmetic);
    }

    #[test]
    fn a_creation_field_left_zero_reads_as_no_birth_time() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let entry = entry_of(&image, b"EMPTY      ");
        let birth = |bytes: &[u8]| {
            let mut r = Reader::open(Cursor::new(bytes)).expect("open");
            let node = r.lookup(b"/empty").expect("the file");
            FsTree::stat(&mut r, &node, &Synthesis::default())
                .expect("stat")
                .meta
                .btime
        };
        // A field the writer filled is the birth time.
        assert!(birth(image.as_bytes()).is_some());
        // Zeroed whole, it is the format's record that nothing kept one.
        let mut bytes = image.as_bytes().to_vec();
        bytes[entry + 13] = 0;
        bytes[entry + 14..entry + 18].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(birth(&bytes), None);
        // The root has no entry, and so no birth time.
        let mut r = Reader::open(Cursor::new(image.as_bytes())).expect("open");
        let root = r.root();
        let stat = FsTree::stat(&mut r, &root, &Synthesis::default()).expect("stat");
        assert_eq!(stat.meta.btime, None);
    }

    /// Where the directory entry whose short name is `name` begins, as a byte offset into
    /// `image`.
    ///
    /// Found by scanning the root region for the eleven-byte field rather than computed, so a
    /// case that patches an entry stays correct when the order a directory is written in
    /// changes.
    #[test]
    fn a_directory_two_entries_lead_to_is_refused_strictly_and_passed_over_leniently() {
        // /EFI/BOOT's entry repointed at /EFI's own first cluster: a directory that is its own
        // child. A FAT directory has one name, so a strict read refuses the volume; a lenient
        // one lists the name and does not descend into the cluster a second time.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let efi = match reader(&image).lookup(b"/EFI").expect("lookup").storage {
            Storage::Chain(start) => start,
            _ => panic!("the fixture's directory owns no chain"),
        };
        let entry = entry_of(&image, b"BOOT       ");
        let mut bytes = image.as_bytes().to_vec();
        bytes[entry + 26..entry + 28].copy_from_slice(&((efi & 0xffff) as u16).to_le_bytes());
        bytes[entry + 20..entry + 22].copy_from_slice(&((efi >> 16) as u16).to_le_bytes());

        let err = Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::RepeatedDirectory { cluster } if cluster == efi),
            "{err:?}"
        );

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let paths: Vec<Vec<u8>> = r
            .walk()
            .expect("a lenient read passes it over")
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert!(paths.contains(&b"/EFI/BOOT".to_vec()));
        assert!(
            !paths.iter().any(|p| p.starts_with(b"/EFI/BOOT/")),
            "the repeat is not descended into: {paths:?}"
        );
    }

    #[test]
    fn a_scan_names_the_directory_a_strict_walk_refuses_for_its_second_name() {
        // `/EFI/BOOT` pointed at `/EFI`'s own first cluster on every type, and at the root's
        // on the type whose root has one: a directory that is its own descendant. The scan
        // says what the walk stops at, in the walk's words.
        for (fat_type, image) in each_type() {
            let mut targets = vec![cluster_of(&image, b"/EFI")];
            if let Storage::Chain(root) = reader(&image).root().storage {
                targets.push(root);
            }
            let entry = entry_of(&image, b"BOOT       ");
            for cluster in targets {
                let mut bytes = image.as_bytes().to_vec();
                point_at(&mut bytes, entry, cluster);
                let (strict, report) = walked_and_scanned(&bytes);
                let repeat = ReadError::RepeatedDirectory { cluster };
                assert_eq!(strict.expect_err("a strict walk refuses it"), repeat);
                assert!(
                    report.anomalies().iter().any(
                        |a| a.detail == repeat.to_string() && a.severity == Severity::Integrity
                    ),
                    "{fat_type:?} cluster {cluster}: {:?}",
                    report.anomalies()
                );
            }
        }
    }

    #[test]
    fn a_directory_entry_with_no_first_cluster_is_found_and_refused_strictly() {
        // `/EFI/BOOT` with its first cluster zeroed: a directory entry whose storage is not
        // there. The pinned `fsck.fat` removes such an entry (observed).
        for (fat_type, image) in each_type() {
            let entry = entry_of(&image, b"BOOT       ");
            let mut bytes = image.as_bytes().to_vec();
            point_at(&mut bytes, entry, 0);
            let (strict, report) = walked_and_scanned(&bytes);
            let err = strict.expect_err("a strict walk refuses it");
            assert!(
                matches!(err, ReadError::DirectoryWithoutAllocation { .. }),
                "{fat_type:?}: {err:?}"
            );
            assert!(
                report
                    .anomalies()
                    .iter()
                    .any(|a| a.detail == err.to_string() && a.severity == Severity::Structural),
                "{fat_type:?}: {:?}",
                report.anomalies()
            );
            // A lenient read lists the name and finds nothing below it.
            let paths: Vec<Vec<u8>> = Reader::open_with(
                Cursor::new(bytes.as_slice()),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open")
            .walk()
            .expect("a lenient walk")
            .into_iter()
            .map(|e| e.path)
            .collect();
            assert!(paths.contains(&b"/EFI/BOOT".to_vec()), "{fat_type:?}");
            assert!(
                !paths.iter().any(|p| p.starts_with(b"/EFI/BOOT/")),
                "{fat_type:?}: {paths:?}"
            );
        }
    }

    /// The first cluster `path` names on `image`.
    fn cluster_of(image: &Image, path: &[u8]) -> u32 {
        match reader(image).lookup(path).expect("lookup").storage {
            Storage::Chain(start) => start,
            _ => panic!("{} owns no chain", String::from_utf8_lossy(path)),
        }
    }

    /// Write `cluster` into the 32-byte entry at `off`, both halves.
    fn point_at(bytes: &mut [u8], off: usize, cluster: u32) {
        bytes[off + 20..off + 22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        bytes[off + 26..off + 28].copy_from_slice(&((cluster & 0xffff) as u16).to_le_bytes());
    }

    /// A lenient reader over `bytes`.
    fn lenient(bytes: &[u8]) -> Reader<Cursor<&[u8]>> {
        Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open")
    }

    /// What a strict walk and a scan make of `bytes`.
    ///
    /// A lenient walk is held to the strict one on the way: where the strict one stops at a
    /// deviation, the lenient one reads the tree and says it went past that one, and where it
    /// does not, the lenient one has nothing to say.
    fn walked_and_scanned(bytes: &[u8]) -> (Result<Vec<WalkEntry>, ReadError>, ScanReport) {
        let strict = Reader::open(Cursor::new(bytes))
            .expect("a strict open")
            .walk();
        let mut read = lenient(bytes);
        read.walk().expect("a lenient walk");
        let passed = read.passed_deviations();
        match &strict {
            Ok(_) => assert!(passed.is_empty(), "{:#?}", passed.findings()),
            Err(err) => assert!(
                passed
                    .findings()
                    .iter()
                    .any(|f| f.detail == err.to_string()),
                "{err}: {:#?}",
                passed.findings()
            ),
        }
        (strict, lenient(bytes).scan())
    }

    #[test]
    fn a_first_cluster_the_volume_lacks_is_refused_whatever_the_tables_slack_holds() {
        // The table is whole sectors, so it has entries past the last cluster's. An entry
        // beginning at one of those, where the slack holds the mark that ends a chain, reads as
        // a whole chain of one cluster until its storage is asked for. The pinned `fsck.fat`
        // truncates such a file (observed).
        for (fat_type, image) in each_type() {
            let layout = *image.layout();
            let past = layout.clusters + 2;
            assert!(
                past < layout.max_table_entries(),
                "{fat_type:?}: the fixture's table has slack"
            );
            for slack in [table::FREE, table::tail_entry(fat_type)] {
                for name in [b"README  TXT", b"EFI        "] {
                    let mut bytes = image.as_bytes().to_vec();
                    for copy in 0..layout.fats {
                        let table = at(&layout, layout.fat_start_sector(copy).expect("a table"));
                        let end = at(&layout, layout.fat_sectors);
                        table::write_entry(fat_type, &mut bytes[table..table + end], past, slack);
                    }
                    let entry = entry_of(&image, name);
                    point_at(&mut bytes, entry, past);
                    let (strict, report) = walked_and_scanned(&bytes);
                    let err = strict.expect_err("a strict walk refuses it");
                    assert!(
                        matches!(err, ReadError::FirstClusterOutOfRange { cluster, .. } if cluster == past),
                        "{fat_type:?}: {err:?}"
                    );
                    assert_eq!(
                        report
                            .anomalies()
                            .iter()
                            .filter(|a| a.severity == Severity::Structural)
                            .map(|a| a.detail.clone())
                            .collect::<Vec<_>>(),
                        [err.to_string()],
                        "{fat_type:?}: the entry is named once"
                    );
                }
            }
        }
    }

    #[test]
    fn a_length_past_its_chain_is_graded_as_the_read_that_refuses_it() {
        // `/a-long-file-name.text` records 5,000 bytes over the clusters they take. Its length
        // is moved past the chain's end, and then to less than the chain holds.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let bpc = image.layout().bytes_per_cluster();
        let entry = entry_of(&image, b"A-LONG~2TEX");
        let held = 5000u32.div_ceil(bpc) * bpc;
        let with_length = |size: u32| {
            let mut bytes = image.as_bytes().to_vec();
            bytes[entry + 28..entry + 32].copy_from_slice(&size.to_le_bytes());
            bytes
        };

        let long = with_length(held + 1);
        let (strict, report) = walked_and_scanned(&long);
        strict.expect("no name departs from the format");
        assert_eq!(report.worst_severity(), Some(Severity::Structural));
        let mut r = Reader::open(Cursor::new(&long[..])).expect("open");
        let file = r.lookup(b"/a-long-file-name.text").expect("lookup");
        let err = r
            .read_data(&file)
            .map(|data| data.len())
            .expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::ChainTooShort { read, .. } if read == u64::from(held)),
            "{err:?}"
        );

        // A lenient read hands back the length the entry records: the bytes the chain holds
        // and a zero for the one it does not.
        let mut r = lenient(&long);
        let file = r.lookup(b"/a-long-file-name.text").expect("lookup");
        assert!(r.passed_deviations().is_empty());
        let data = r.read_data(&file).expect("a lenient read");
        assert_eq!(data.len(), held as usize + 1);
        assert_eq!(&data[..5000], &[b'x'; 5000][..]);
        assert_eq!(data[held as usize], 0);
        let passed = r.passed_deviations().findings().to_vec();
        assert_eq!(passed.len(), 1, "{passed:#?}");
        // Read again a window at a time: each window past the chain's end meets the same
        // fault, which is the file's and is held once.
        let mut window = [0xaa_u8; 1];
        for at in [u64::from(held), u64::from(held) - 1, u64::from(held)] {
            assert_eq!(r.read_into(&file, at, &mut window).expect("a window"), 1);
            assert_eq!(window, [0]);
        }
        assert_eq!(r.passed_deviations().findings(), passed);

        // A chain past the length is clusters the file holds and does not read, which the
        // table and the entry disagree about. The file reads whole, and the scan says so at
        // the severity a verdict turns on.
        let (strict, report) = walked_and_scanned(&with_length(held - bpc));
        strict.expect("no name departs from the format");
        assert_eq!(report.worst_severity(), Some(Severity::Integrity));
    }

    #[test]
    fn a_source_ending_anywhere_is_read_to_its_end_and_never_fails_as_the_source() {
        // A volume cut at every sector it has anything in, and at a byte inside one. A strict
        // open refuses what is left, naming where the source ends; a lenient one opens it,
        // hands back every file at its length, and says it read past the source's end.
        for (fat_type, image) in [
            (
                FatType::Fat12,
                image(2, FatTypeRequest::Exactly(FatType::Fat12)),
            ),
            (
                FatType::Fat16,
                image(16, FatTypeRequest::Exactly(FatType::Fat16)),
            ),
            (FatType::Fat32, image(2, FatTypeRequest::UndersizedFat32)),
        ] {
            let whole = image.as_bytes();
            let bpc = image.layout().bytes_per_cluster();
            let contents = |r: &mut Reader<Cursor<&[u8]>>| {
                let mut out = Vec::new();
                r.walk_with::<ReadError>(|r, entry| {
                    let data = r.read_data(&entry.node)?;
                    if !entry.node.is_dir() {
                        assert_eq!(data.len(), entry.node.size as usize);
                    }
                    // A window reads what the whole read has there, wherever in a cluster it
                    // begins.
                    for at in (0..data.len()).step_by(777) {
                        let mut window = [0xA5; 100];
                        let got = r.read_into(&entry.node, at as u64, &mut window)?;
                        assert_eq!(window[..got], data[at..data.len().min(at + 100)]);
                        // And so does the file's run, read as a deleted file's is.
                        let Storage::Chain(first) = entry.node.storage else {
                            continue;
                        };
                        let run = Deleted {
                            name: Vec::new(),
                            short_name: Vec::new(),
                            has_long_name: false,
                            name_end_seen: true,
                            node: entry.node,
                            index: 0,
                            run: Some(DeletedRun {
                                first,
                                clusters: entry.node.size.div_ceil(bpc),
                                declared: false,
                                free: None,
                            }),
                        };
                        let mut deleted = [0x5A; 100];
                        assert_eq!(r.read_deleted_into(&run, at as u64, &mut deleted)?, got);
                        assert_eq!(deleted[..got], window[..got]);
                    }
                    out.push((entry.path, data));
                    Ok(())
                })
                .map(|()| out)
            };
            let tree = contents(&mut reader(&image)).expect("the whole volume");
            let layout = *image.layout();
            let used = whole.iter().rposition(|&b| b != 0).expect("bytes") + 1;
            let step = layout.bytes_per_sector as usize;
            let mut differed = 0;
            for cut in (step..used + step)
                .step_by(step)
                .flat_map(|at| [at, at + 7])
            {
                let bytes = &whole[..cut];
                let short = ReadError::SourceTooShort {
                    sectors: layout.total_sectors,
                    held: (cut / step) as u32,
                };
                assert_eq!(
                    Reader::open(Cursor::new(bytes)).map(drop),
                    Err(short.clone()),
                    "{fat_type:?} at {cut}"
                );
                let mut r = lenient(bytes);
                let read = contents(&mut r).expect("a lenient read");
                assert!(
                    r.passed_deviations()
                        .findings()
                        .iter()
                        .any(|f| f.detail == short.to_string()),
                    "{fat_type:?} at {cut}"
                );
                if read != tree {
                    differed += 1;
                }
                let report = lenient(bytes).scan();
                assert_eq!(report.worst_severity(), Some(Severity::Structural));
                assert!(report.source_failures().is_empty());
                for anomaly in report.anomalies() {
                    assert!(
                        !anomaly.detail.contains("i/o error"),
                        "{fat_type:?} at {cut}: {}",
                        anomaly.detail
                    );
                }
            }
            assert!(differed > 10, "{differed}");
        }
    }

    #[test]
    fn two_long_names_that_read_as_one_text_are_not_called_one_name() {
        // The last unit of each of two long names replaced by a surrogate with no partner, a
        // different one in each. The names the volume stores differ and the text they read as
        // does not, so a path has room for the first alone, and a walk says it left the other
        // out.
        let m = Metadata::new(0o644, TIME);
        let source = TreeBuilder::new()
            .file(b"/a long names 1".to_vec(), b"one".to_vec(), m)
            .file(b"/a long names 2".to_vec(), b"two".to_vec(), m);
        let image = format(
            source,
            16 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        let mut bytes = image.as_bytes().to_vec();
        for (digit, unit) in [(b'1', 0xD800u16), (b'2', 0xD801)] {
            // The fourteenth unit, which opens the run's second entry: the first on disk.
            let at = bytes
                .windows(5)
                .position(|w| w == [0x42, digit, 0, 0, 0])
                .expect("the entry holding the last unit");
            bytes[at + 1..at + 3].copy_from_slice(&unit.to_le_bytes());
        }
        let (strict, report) = walked_and_scanned(&bytes);
        assert!(matches!(
            strict.expect_err("a strict walk refuses it"),
            ReadError::IllFormedLongName { .. }
        ));
        let table = report.to_report().to_table();
        assert!(table.contains("read as one text"), "{table}");
        assert_eq!(
            report.worst_severity(),
            Some(Severity::Conformance),
            "{table}"
        );
        let mut r = lenient(&bytes);
        assert_eq!(r.walk().expect("a lenient walk").len(), 1);
        assert!(
            r.passed_deviations()
                .findings()
                .iter()
                .any(|f| f.detail.contains("read as one text"))
        );
    }

    #[test]
    fn a_dot_entry_naming_another_cluster_is_found_and_refused_strictly() {
        // `/EFI/BOOT`'s `.` names its own first cluster and its `..` names `/EFI`'s: each is
        // pointed one cluster on, on every type. Documented, and what the pinned `fsck.fat`
        // repairs.
        for (fat_type, image) in each_type() {
            let efi = cluster_of(&image, b"/EFI");
            let boot = cluster_of(&image, b"/EFI/BOOT");
            let layout = *image.layout();
            let at_boot = at(
                &layout,
                layout.cluster_start_sector(boot).expect("a cluster"),
            );
            for (slot, name, expected) in [(0usize, ".", boot), (1, "..", efi)] {
                let mut bytes = image.as_bytes().to_vec();
                point_at(&mut bytes, at_boot + slot * DIR_ENTRY_SIZE, expected + 1);
                let (strict, report) = walked_and_scanned(&bytes);
                let wrong = ReadError::DotEntryTarget {
                    path: b"/EFI/BOOT".to_vec(),
                    name,
                    found: expected + 1,
                    expected,
                };
                assert_eq!(strict.expect_err("a strict walk refuses it"), wrong);
                assert!(
                    report
                        .anomalies()
                        .iter()
                        .any(|a| a.detail == wrong.to_string()
                            && a.severity == Severity::Integrity),
                    "{fat_type:?} {name}: {:?}",
                    report.anomalies()
                );
            }
        }
    }

    #[test]
    fn the_high_half_of_a_dot_entrys_cluster_counts_on_fat32_alone() {
        // On FAT32 the two halves are one number, and a `..` whose high half is wrong names a
        // cluster 65536 away. On FAT12 and FAT16 the high half is not part of the number, and
        // a driver of that era left what it liked there, so the same bytes are no finding.
        for (fat_type, image) in each_type() {
            let boot = cluster_of(&image, b"/EFI/BOOT");
            let layout = *image.layout();
            let off = at(
                &layout,
                layout.cluster_start_sector(boot).expect("a cluster"),
            ) + DIR_ENTRY_SIZE
                + 20;
            let mut bytes = image.as_bytes().to_vec();
            bytes[off..off + 2].copy_from_slice(&1u16.to_le_bytes());
            let (strict, report) = walked_and_scanned(&bytes);
            if fat_type == FatType::Fat32 {
                assert!(
                    matches!(
                        strict,
                        Err(ReadError::DotEntryTarget { name: "..", found, .. }) if found >> 16 == 1
                    ),
                    "{strict:?}"
                );
            } else {
                assert!(strict.is_ok(), "{fat_type:?}: {strict:?}");
                assert!(report.is_clean(), "{fat_type:?}: {:?}", report.anomalies());
            }
        }
    }

    #[test]
    fn a_dot_entry_missing_or_out_of_place_is_found_and_never_an_entry() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let efi = cluster_of(&image, b"/EFI");
        let boot = cluster_of(&image, b"/EFI/BOOT");
        let at_efi = at(
            &layout,
            layout.cluster_start_sector(efi).expect("a cluster"),
        );
        let at_boot = at(
            &layout,
            layout.cluster_start_sector(boot).expect("a cluster"),
        );
        let at_root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let sound: Vec<Vec<u8>> = reader(&image)
            .walk()
            .expect("walk")
            .into_iter()
            .map(|e| e.path)
            .collect();
        // The first free slot of a directory, which ends it: a slot written there, with the
        // one after it still free, is the directory's last entry.
        let free = |bytes: &[u8], dir: usize| {
            (0..)
                .map(|n| dir + n * DIR_ENTRY_SIZE)
                .find(|&off| bytes[off] == 0)
                .expect("a free slot")
        };

        // What is wrong, how the bytes are damaged to say so, and the finding's last words.
        type Case<'a> = (&'a str, Box<dyn Fn(&mut Vec<u8>) + 'a>, &'a str);
        let cases: [Case<'_>; 5] = [
            (
                "a `..` in slot 3 of /EFI",
                Box::new(|b: &mut Vec<u8>| {
                    let to = free(b, at_efi);
                    let dotdot = b[at_efi + DIR_ENTRY_SIZE..at_efi + 2 * DIR_ENTRY_SIZE].to_vec();
                    b[to..to + DIR_ENTRY_SIZE].copy_from_slice(&dotdot);
                }),
                "/EFI: entry 3 is a `..` entry, where the format puts none",
            ),
            (
                "a `..` in the root",
                Box::new(|b: &mut Vec<u8>| {
                    let to = free(b, at_root);
                    let dotdot = b[at_efi + DIR_ENTRY_SIZE..at_efi + 2 * DIR_ENTRY_SIZE].to_vec();
                    b[to..to + DIR_ENTRY_SIZE].copy_from_slice(&dotdot);
                }),
                "a `..` entry, where the format puts none",
            ),
            (
                "a `..` without the directory attribute",
                Box::new(|b: &mut Vec<u8>| b[at_boot + DIR_ENTRY_SIZE + 11] = 0x20),
                "/EFI/BOOT: the `..` entry does not carry the directory attribute",
            ),
            (
                "a `.` deleted",
                Box::new(|b: &mut Vec<u8>| b[at_boot] = 0xE5),
                "/EFI/BOOT: entry 0 is not the `.` entry the format puts there",
            ),
            (
                "a `..` named otherwise",
                Box::new(|b: &mut Vec<u8>| b[at_boot + DIR_ENTRY_SIZE + 1] = b'X'),
                "/EFI/BOOT: entry 1 is not the `..` entry the format puts there",
            ),
        ];
        for (what, damage, detail) in cases {
            let mut bytes = image.as_bytes().to_vec();
            damage(&mut bytes);
            let (strict, report) = walked_and_scanned(&bytes);
            assert!(
                matches!(strict, Err(ReadError::BadDotEntry { .. })),
                "{what}: {strict:?}"
            );
            let found: Vec<&Anomaly> = report
                .anomalies()
                .iter()
                .filter(|a| a.detail.ends_with(detail))
                .collect();
            assert_eq!(found.len(), 1, "{what}: {:?}", report.anomalies());
            assert_eq!(found[0].severity, Severity::Conformance, "{what}");
            // Whatever is wrong with it, a dot entry is never an entry of the directory.
            let mut lenient = Reader::open_with(
                Cursor::new(bytes.as_slice()),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open");
            let paths: Vec<Vec<u8>> = lenient
                .walk()
                .expect("a lenient walk")
                .into_iter()
                .map(|e| e.path)
                // A `..` renamed is an ordinary entry by the format's rules, and is listed.
                .filter(|p| !p.ends_with(b"/.X"))
                .collect();
            assert_eq!(paths, sound, "{what}");
        }
    }

    /// What a strict walk, a lenient walk, and a scan make of `bytes`: whether the strict walk
    /// was refused, the lenient walk's paths, and the findings.
    fn read_three_ways(bytes: &[u8]) -> (bool, Vec<Vec<u8>>, ScanReport) {
        let refused = Reader::open(Cursor::new(bytes))
            .expect("a strict open")
            .walk()
            .is_err();
        let mut lenient = Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        let paths = lenient
            .walk()
            .expect("a lenient walk")
            .into_iter()
            .map(|e| e.path)
            .collect();
        (refused, paths, lenient.scan())
    }

    #[test]
    fn a_character_the_format_reserves_in_a_name_is_named_and_the_name_handed_back() {
        // Documented: a short name's field reserves `+` and a leading space, and a long name
        // reserves `:`. Each is a conformance finding and the name is still read as stored.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let bootx64 = entry_of(&image, b"BOOTX64 EFI");
        let readme = entry_of(&image, b"README  TXT");
        // The fifth unit of the run in front of `readme.txt`, which is where its `m` is.
        let unit = readme - DIR_ENTRY_SIZE + 9;
        assert_eq!(
            &image.as_bytes()[unit..unit + 2],
            b"m\0",
            "the fixture's long name"
        );
        // What is wrong, the byte written and where, the path a lenient walk lists, and the
        // name and code the finding carries.
        type Case<'a> = (&'a str, usize, u8, &'a [u8], &'a str, u32);
        let cases: [Case<'_>; 3] = [
            (
                "a short `+`",
                bootx64 + 1,
                b'+',
                b"/EFI/BOOT/B+OTX64.EFI",
                "short",
                0x2b,
            ),
            ("a long `:`", unit, b':', b"/read:e.txt", "long", 0x3a),
            (
                "a leading space",
                bootx64,
                b' ',
                b"/EFI/BOOT/ OOTX64.EFI",
                "short",
                0x20,
            ),
        ];
        for (what, at, byte, listed, field, code) in cases {
            let mut bytes = image.as_bytes().to_vec();
            bytes[at] = byte;
            let (refused, paths, report) = read_three_ways(&bytes);
            assert!(refused, "{what}: a strict walk refuses it");
            assert!(paths.contains(&listed.to_vec()), "{what}: {paths:?}");
            let named: Vec<&Anomaly> = report
                .anomalies()
                .iter()
                .filter(|a| a.detail.contains(&format!("the {field} name at entry")))
                .collect();
            assert_eq!(named.len(), 1, "{what}: {:?}", report.anomalies());
            assert_eq!(named[0].severity, Severity::Conformance, "{what}");
            assert!(
                named[0].detail.contains(&format!("{code:#06x}")),
                "{what}: {}",
                named[0].detail
            );
        }
        // 0x05 in the first byte stands for 0xE5, which is not reserved: what it draws is the
        // remark every byte above ASCII read under no code page draws.
        let mut bytes = image.as_bytes().to_vec();
        bytes[bootx64] = 0x05;
        let (_, _, report) = read_three_ways(&bytes);
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("the format reserves")),
            "{:?}",
            report.anomalies()
        );
        // And a volume this crate wrote carries none of these.
        let (_, _, report) = read_three_ways(image.as_bytes());
        assert!(report.is_clean(), "{:?}", report.anomalies());
    }

    #[test]
    fn two_names_one_directory_cannot_tell_apart_are_integrity_damage() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let at_root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let boot = cluster_of(&image, b"/EFI/BOOT");
        let at_boot = at(
            &layout,
            layout.cluster_start_sector(boot).expect("a cluster"),
        );
        let bootx64 = entry_of(&image, b"BOOTX64 EFI");
        let readme = entry_of(&image, b"README  TXT");
        let free = |bytes: &[u8], dir: usize| {
            (0..)
                .map(|n| dir + n * DIR_ENTRY_SIZE)
                .find(|&off| bytes[off] == 0)
                .expect("a free slot")
        };
        let copy = |bytes: &mut Vec<u8>, from: std::ops::Range<usize>, to: usize| {
            let slots = bytes[from].to_vec();
            bytes[to..to + slots.len()].copy_from_slice(&slots);
        };

        // The same short name twice.
        let mut twice = image.as_bytes().to_vec();
        let to = free(&twice, at_boot);
        copy(&mut twice, bootx64..bootx64 + DIR_ENTRY_SIZE, to);
        // `readme.txt`'s short entry alone, without its run: a short name `README.TXT` beside
        // the long name `readme.txt`, which a lookup folds to the same name.
        let mut alias = image.as_bytes().to_vec();
        let to = free(&alias, at_root);
        copy(&mut alias, readme..readme + DIR_ENTRY_SIZE, to);
        // The run and its entry again, under another short name and a long one that differs
        // only in case: two long names one lookup cannot choose between.
        let mut cased = image.as_bytes().to_vec();
        let to = free(&cased, at_root);
        let run = readme - DIR_ENTRY_SIZE;
        copy(&mut cased, run..readme + DIR_ENTRY_SIZE, to);
        let short = to + DIR_ENTRY_SIZE;
        cased[short..short + 11].copy_from_slice(b"README~2TXT");
        let checksum = DirEntry::read_from(&cased[short..short + DIR_ENTRY_SIZE])
            .expect("an entry")
            .lfn_checksum();
        cased[to + 13] = checksum;
        cased[to + 1] = b'R';

        // A lenient walk keeps both entries of a pair that differ in case, since their paths
        // differ, and one of a pair that is one path twice.
        for (what, bytes, path, entries) in [
            (
                "one short name twice",
                twice,
                &b"/EFI/BOOT/BOOTX64.EFI"[..],
                1,
            ),
            ("a long name and a short one", alias, b"/readme.txt", 2),
            ("two long names", cased, b"/readme.txt", 2),
        ] {
            let (refused, paths, report) = read_three_ways(&bytes);
            assert!(refused, "{what}: a strict walk refuses it");
            let leaf = *crate::path::canonical_parts(path).last().expect("a name");
            assert_eq!(
                paths
                    .iter()
                    .filter(|p| {
                        crate::path::canonical_parts(p)
                            .last()
                            .is_some_and(|n| n.eq_ignore_ascii_case(leaf))
                    })
                    .count(),
                entries,
                "{what}: a lenient walk lists each path once: {paths:?}"
            );
            let found: Vec<&Anomaly> = report
                .anomalies()
                .iter()
                .filter(|a| a.detail.contains("once case is folded"))
                .collect();
            assert_eq!(found.len(), 1, "{what}: {:?}", report.anomalies());
            assert_eq!(found[0].severity, Severity::Integrity, "{what}");
        }
    }

    /// The findings of a lenient scan of `bytes` that name `detail`.
    fn findings_naming(bytes: &[u8], detail: &str) -> Vec<Anomaly> {
        Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open")
        .scan()
        .anomalies()
        .iter()
        .filter(|a| a.detail.contains(detail))
        .cloned()
        .collect()
    }

    #[test]
    fn a_directory_entry_recording_a_length_is_remarked_on() {
        // Documented: a directory's entry records no length, its chain being its length. No
        // driver reads the field, so it is a remark; the pinned checker clears it.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let efi = entry_of(&image, b"EFI        ");
        let mut bytes = image.as_bytes().to_vec();
        bytes[efi + 28..efi + 32].copy_from_slice(&512u32.to_le_bytes());
        let found = findings_naming(&bytes, "where a directory records none");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, Severity::Cosmetic);
        // A remark, so a strict walk reads the directory whole.
        assert_eq!(
            Reader::open(Cursor::new(bytes.as_slice()))
                .expect("open")
                .walk()
                .expect("a strict walk")
                .len(),
            7
        );
    }

    #[test]
    fn a_label_is_one_entry_in_the_root_and_nothing_else_is_one() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let at_root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let efi = cluster_of(&image, b"/EFI");
        let at_efi = at(
            &layout,
            layout.cluster_start_sector(efi).expect("a cluster"),
        );
        let label = entry_of(&image, b"FERROSYS   ");
        let free = |bytes: &[u8], dir: usize| {
            (0..)
                .map(|n| dir + n * DIR_ENTRY_SIZE)
                .find(|&off| bytes[off] == 0)
                .expect("a free slot")
        };
        let label_of = |bytes: &[u8]| {
            Reader::open_with(
                Cursor::new(bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open")
            .volume_label()
            .expect("the label")
        };

        // A second label in the root: the first is the volume's.
        let mut second = image.as_bytes().to_vec();
        let to = free(&second, at_root);
        let mut entry = second[label..label + DIR_ENTRY_SIZE].to_vec();
        entry[..11].copy_from_slice(b"SECOND     ");
        second[to..to + DIR_ENTRY_SIZE].copy_from_slice(&entry);
        let found = findings_naming(&second, "is a second volume label");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, Severity::Conformance);
        assert_eq!(label_of(&second), Some(b"FERROSYS".to_vec()));

        // A label in a subdirectory, where the format defines none.
        let mut misplaced = image.as_bytes().to_vec();
        let to = free(&misplaced, at_efi);
        let entry = misplaced[label..label + DIR_ENTRY_SIZE].to_vec();
        misplaced[to..to + DIR_ENTRY_SIZE].copy_from_slice(&entry);
        let found = findings_naming(&misplaced, "a volume label entry sits at entry");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, Severity::Conformance);

        // The label's entry carrying the directory attribute too: neither a label nor a
        // directory, so the label is the boot sector's copy, as it is for a volume whose root
        // holds none.
        let mut both = image.as_bytes().to_vec();
        both[label + 11] |= 0x10;
        let found = findings_naming(&both, "neither a label nor a directory");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, Severity::Conformance);
        let walked: Vec<Vec<u8>> = Reader::open_with(
            Cursor::new(both.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open")
        .walk()
        .expect("walk")
        .into_iter()
        .map(|e| e.path)
        .collect();
        assert!(
            !walked.iter().any(|p| p.starts_with(b"/FERROSYS")),
            "{walked:?}"
        );
    }

    #[test]
    fn the_free_count_the_information_sector_keeps_is_held_to_the_table() {
        // A hint that is out of date is remarked on; one past the volume's clusters is one no
        // driver kept. exFAT's fullness is graded the same two ways.
        let image = image(512, FatTypeRequest::Exactly(FatType::Fat32));
        let layout = *image.layout();
        let info = at(
            &layout,
            u32::from(layout.fat32.expect("FAT32").fs_info_sector),
        ) + 488;
        let stated = u32::from_le_bytes(image.as_bytes()[info..info + 4].try_into().expect("four"));
        for (value, detail, severity) in [
            (stated - 1, "clusters free", Some(Severity::Cosmetic)),
            (
                layout.clusters + 1,
                "more clusters than",
                Some(Severity::Conformance),
            ),
            (u32::MAX, "free-cluster hint", None),
        ] {
            let mut bytes = image.as_bytes().to_vec();
            bytes[info..info + 4].copy_from_slice(&value.to_le_bytes());
            let found = findings_naming(&bytes, detail);
            match severity {
                Some(severity) => {
                    assert_eq!(found.len(), 1, "{value}: {found:?}");
                    assert_eq!(found[0].severity, severity, "{value}");
                }
                // The sentinel says the count is not known, which is not a stale count.
                None => assert!(found.is_empty(), "{value}: {found:?}"),
            }
        }
        // The count this crate writes is the table's.
        assert!(findings_naming(image.as_bytes(), "free-cluster hint").is_empty());
    }

    #[test]
    fn a_long_name_ends_at_its_terminator_or_its_padding_and_ill_padding_is_remarked_on() {
        // `readme.txt` is ten units in a thirteen-unit entry: a zero, then two of padding.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let run = entry_of(&image, b"README  TXT") - DIR_ENTRY_SIZE;
        // Units 10, 11 and 12 of the entry, by their byte offsets in it.
        let (nul, pad, last) = (run + 24, run + 28, run + 30);
        assert_eq!(&image.as_bytes()[nul..nul + 2], &[0, 0]);
        assert_eq!(&image.as_bytes()[last..last + 2], &[0xff, 0xff]);
        for (what, at, unit) in [
            ("padding where the zero is", nul, 0xFFFFu16),
            ("a character after the zero", pad, u16::from(b'A')),
        ] {
            let mut bytes = image.as_bytes().to_vec();
            bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            let found = findings_naming(&bytes, "not padded the way the format pads one");
            assert_eq!(found.len(), 1, "{what}: {found:?}");
            assert_eq!(found[0].severity, Severity::Cosmetic, "{what}");
            let names: Vec<Vec<u8>> = Reader::open(Cursor::new(bytes.as_slice()))
                .expect("open")
                .walk()
                .expect("a strict walk")
                .into_iter()
                .map(|e| e.path)
                .collect();
            assert!(
                names.contains(&b"/readme.txt".to_vec()),
                "{what}: {names:?}"
            );
        }
    }

    #[test]
    fn a_long_name_past_the_format_s_cap_is_named_and_read() {
        // Twenty entries carry 260 units and the format caps a name at 255. A run of twenty
        // full entries in front of one short entry, in a directory with room for it.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let boot = cluster_of(&image, b"/EFI/BOOT");
        let dir = at(
            &layout,
            layout.cluster_start_sector(boot).expect("a cluster"),
        );
        let mut bytes = image.as_bytes().to_vec();
        let first_free = (0..)
            .map(|n| dir + n * DIR_ENTRY_SIZE)
            .find(|&off| bytes[off] == 0)
            .expect("a free slot");
        let mut short = bytes[entry_of(&image, b"BOOTX64 EFI")..][..DIR_ENTRY_SIZE].to_vec();
        short[..11].copy_from_slice(b"LONGNAMETXT");
        let checksum = DirEntry::read_from(&short)
            .expect("an entry")
            .lfn_checksum();
        for (n, ordinal) in (1..=LFN_MAX_ENTRIES as u8).rev().enumerate() {
            let lfn = LfnEntry {
                order: ordinal | if n == 0 { LFN_LAST_ENTRY } else { 0 },
                name: [u16::from(b'a'); LFN_CHARS_PER_ENTRY],
                checksum,
            };
            let at = first_free + n * DIR_ENTRY_SIZE;
            lfn.write_to(&mut bytes[at..at + DIR_ENTRY_SIZE])
                .expect("write");
        }
        let at = first_free + LFN_MAX_ENTRIES * DIR_ENTRY_SIZE;
        bytes[at..at + DIR_ENTRY_SIZE].copy_from_slice(&short);

        let found = findings_naming(&bytes, "units");
        assert!(found.iter().any(|a| a.detail.contains("260")), "{found:?}");
        let mut lenient = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let long = format!("/EFI/BOOT/{}", "a".repeat(260));
        assert!(lenient.lookup(long.as_bytes()).is_ok(), "the name is read");
        assert!(matches!(
            Reader::open(Cursor::new(bytes.as_slice()))
                .expect("open")
                .walk(),
            Err(ReadError::LongNameTooLong { units: 260, .. })
        ));
    }

    #[test]
    fn a_bad_cluster_mark_inside_a_chain_ends_the_read_and_is_named() {
        // The mark says a cluster is unusable, so no chain may run through it.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let start = cluster_of(&image, b"/a-long-file-name.text");
        let mut bytes = image.as_bytes().to_vec();
        let bad = table::bad_cluster(FatType::Fat16);
        for copy in 0..layout.fats {
            let entry =
                at(&layout, layout.fat_start_sector(copy).expect("a copy")) + start as usize * 2;
            bytes[entry..entry + 2].copy_from_slice(&(bad as u16).to_le_bytes());
        }
        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let node = r.lookup(b"/a-long-file-name.text").expect("the name");
        assert_eq!(
            r.read_data(&node)
                .expect_err("the chain runs through a bad cluster"),
            ReadError::BadChainEntry {
                cluster: start,
                entry: bad,
            }
        );
        assert_eq!(findings_naming(&bytes, &format!("{bad:#x}")).len(), 1);
    }

    #[test]
    fn a_source_ending_is_filed_under_the_part_of_the_volume_it_ends_in() {
        // Where the source ends is a region of the volume, and the region is the subsystem a
        // scan files the finding under: the source ending among the clusters is not a fault
        // of the table that allocates them.
        for (region, category) in [
            (RESERVED_REGION, Category::BootSector),
            (TABLE_REGION, Category::AllocationTable),
            (ROOT_REGION, Category::Directory),
            (DATA_REGION, Category::DataArea),
        ] {
            let err = ReadError::SourceEnds { sector: 9, region };
            assert_eq!(err.anomaly().category, category, "{region}");
        }
    }

    #[test]
    fn every_read_error_answers_with_an_anomaly_that_says_where_it_was() {
        // Exhaustive by construction is not available for an enum this crate may grow, so the
        // list is kept by hand: each variant answers, in this family's frame.
        let all = [
            ReadError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                message: "x".to_string(),
            },
            ReadError::Io {
                kind: std::io::ErrorKind::Other,
                message: "x".to_string(),
            },
            ReadError::Parse(ParseError::TooShort {
                structure: "x",
                need: 1,
                got: 0,
            }),
            ReadError::BadBootSector {
                field: "x",
                value: 1,
            },
            ReadError::AmbiguousClusterCount { clusters: 4086 },
            ReadError::LargeCluster { bytes: 65536 },
            ReadError::ClusterOutOfRange { cluster: 9 },
            ReadError::BadChainEntry {
                cluster: 9,
                entry: 0,
            },
            ReadError::ChainTooLong {
                start: 2,
                clusters: 4,
            },
            ReadError::OrphanedLongName { index: 0 },
            ReadError::LongNameChecksum {
                index: 0,
                found: 1,
                expected: 2,
            },
            ReadError::LongNameTooLong {
                index: 0,
                units: 260,
            },
            ReadError::LongNamePadding { index: 0 },
            ReadError::IllFormedLongName { index: 0 },
            ReadError::UninterpretedShortName {
                index: 0,
                byte: 0x80,
            },
            ReadError::HostileName { index: 0 },
            ReadError::ReservedCharacter {
                index: 0,
                field: "short",
                code: 0x2b,
            },
            ReadError::IndistinguishableNames { index: 3, first: 2 },
            ReadError::UnsetTimestamp {
                index: 0,
                field: "modification time",
            },
            ReadError::RepeatedDirectory { cluster: 3 },
            ReadError::FilesPastVolume {
                clusters: 9,
                limit: 8,
            },
            ReadError::SourceTooShort {
                sectors: 9,
                held: 8,
            },
            ReadError::CrossLinkedDirectory { cluster: 3 },
            ReadError::SizeWithoutAllocation { index: 0, size: 1 },
            ReadError::FirstClusterOutOfRange {
                index: 0,
                cluster: 9,
            },
            ReadError::SourceEnds {
                sector: 9,
                region: DATA_REGION,
            },
            ReadError::UninterpretedLabel {
                index: 0,
                byte: 0x8E,
            },
            ReadError::NamesReadAlike { index: 3, first: 0 },
            ReadError::DirectoryWithoutAllocation { index: 0 },
            ReadError::DirectoryWithSize { index: 0, size: 1 },
            ReadError::BadDotEntry {
                detail: "x".to_string(),
            },
            ReadError::DotEntryTarget {
                path: b"/x".to_vec(),
                name: "..",
                found: 3,
                expected: 0,
            },
            ReadError::EntriesAfterEnd { index: 0 },
            ReadError::DirectoryTooLong { index: 0, limit: 0 },
            ReadError::MisplacedVolumeLabel { index: 0 },
            ReadError::LabelWithDirectoryAttribute { index: 0 },
            ReadError::SecondVolumeLabel { index: 0 },
            ReadError::LabelBeginsWithSpace { index: 0 },
            ReadError::LabelForbiddenByte { index: 0, byte: 0 },
            ReadError::LabelWithStorage { index: 0 },
            ReadError::LongNameBeforeLabel { index: 0 },
            ReadError::MediaEntryMissing { found: 0 },
            ReadError::AllocationWithoutSize {
                index: 0,
                cluster: 2,
            },
            ReadError::LabelCopyDiffers,
            ReadError::ReservedEntryBits {
                index: 0,
                field: "type",
            },
            ReadError::LostClusters { count: 1, first: 2 },
            ReadError::FreeCountOutOfRange {
                stated: 9,
                clusters: 8,
            },
            ReadError::FreeCountStale {
                stated: 7,
                counted: 8,
            },
            ReadError::NotFound {
                path: b"/x".to_vec(),
            },
            ReadError::NotADirectory {
                path: b"/x".to_vec(),
            },
            ReadError::FileTooLarge { size: 2, limit: 1 },
            ReadError::PathTooLong { limit: MAX_PATH },
            ReadError::WalkTooLarge { limit: 1 },
            ReadError::BackupBootSectorDiffers { sector: 6 },
            ReadError::BadInfoSector { sector: 1 },
            ReadError::BadReservedEntry {
                index: 1,
                found: 0,
                expected: 1,
            },
            ReadError::ChainTooShort {
                start: 2,
                size: 4096,
                read: 512,
            },
            ReadError::MalformedTimestamp {
                index: 0,
                field: "modification time",
            },
            ReadError::SectorOutOfRange {
                sector: 9,
                total_sectors: 8,
            },
            ReadError::TableMismatch {
                copy: 1,
                cluster: 2,
                first: 3,
                other: 4,
            },
            ReadError::TablePaddingMismatch { copy: 1 },
            ReadError::VolumeDirty,
            ReadError::MediaFailure,
        ];
        for err in all {
            let anomaly = err.anomaly();
            assert!(!anomaly.detail.is_empty(), "{err:?}");
            let finding = crate::Deviation::to_finding(&anomaly, 512);
            assert_eq!(finding.family, Family::Fat);
            assert_eq!(finding.category, anomaly.category.as_str());
        }
    }

    fn entry_of(image: &Image, name: &[u8; 11]) -> usize {
        let bytes = image.as_bytes();
        bytes
            .as_chunks::<DIR_ENTRY_SIZE>()
            .0
            .iter()
            .position(|slot| &slot[..11] == name)
            .map(|n| n * DIR_ENTRY_SIZE)
            .unwrap_or_else(|| panic!("no entry is named {}", String::from_utf8_lossy(name)))
    }

    /// A directory of ten short-named files, `N0.TXT` to `N9.TXT`, which the writer lays down
    /// in that order.
    fn ten_names() -> Image {
        let m = |mode| Metadata::new(mode, TIME);
        let mut tree = TreeBuilder::new().directory(b"/D".to_vec(), m(0o755));
        for i in 0..10 {
            tree = tree.file(format!("/D/N{i}.TXT").into_bytes(), b"x".to_vec(), m(0o644));
        }
        format(
            tree,
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format")
    }

    /// Point FAT16 cluster `cluster`'s entry at `value`, in every copy of the table.
    fn link16(bytes: &mut [u8], layout: &FatLayout, cluster: u32, value: u16) {
        for copy in 0..layout.fats {
            let off = at(layout, layout.fat_start_sector(copy).expect("a table"))
                + table::entry_offset(FatType::Fat16, cluster) as usize;
            bytes[off..off + 2].copy_from_slice(&value.to_le_bytes());
        }
    }

    #[test]
    fn a_directory_whose_chain_breaks_keeps_the_entries_before_the_break() {
        // `/D` holds enough names to span clusters, and the table entry of its first cluster
        // is made a value no chain holds. The directory is what its first cluster holds: a
        // strict read names the entry, a lenient one keeps every name read before it, and a
        // scan names the entry once and goes on into the directory. The pinned `fsck.fat`
        // keeps the tree as well (observed).
        let m = |mode| Metadata::new(mode, TIME);
        let mut tree = TreeBuilder::new().directory(b"/D".to_vec(), m(0o755));
        for i in 0..200 {
            tree = tree.file(
                format!("/D/N{i:03}.TXT").into_bytes(),
                b"x".to_vec(),
                m(0o644),
            );
        }
        let image = format(
            tree,
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        let layout = *image.layout();
        let start = cluster_of(&image, b"/D");
        let whole = reader(&image).chain(start).expect("the chain");
        assert!(whole.len() >= 2, "the fixture's directory spans clusters");
        let in_first = layout.bytes_per_cluster() as usize / DIR_ENTRY_SIZE - 2;
        let mut bytes = image.into_bytes();
        link16(&mut bytes, &layout, start, 1);
        let broken = ReadError::BadChainEntry {
            cluster: start,
            entry: 1,
        };

        let (strict, report) = walked_and_scanned(&bytes);
        assert_eq!(strict.expect_err("a strict walk refuses it"), broken);

        let mut lenient = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let kept = lenient.walk().expect("a lenient walk keeps the tree");
        let below = kept.iter().filter(|e| e.path.starts_with(b"/D/")).count();
        assert_eq!(
            below, in_first,
            "every name in the cluster before the break"
        );
        let dir = lenient.lookup(b"/D").expect("lookup");
        assert_eq!(lenient.read_dir(&dir).expect("read").len(), in_first);

        // Named once, where the claim of the chain meets it.
        let named = report
            .anomalies()
            .iter()
            .filter(|a| a.detail == broken.to_string())
            .count();
        assert_eq!(named, 1, "{}", report.to_report().to_table());
        // What nothing reaches is the clusters past the break and the files only those
        // named: a file the first cluster names is reached.
        let lost: u32 = report
            .anomalies()
            .iter()
            .find_map(|a| {
                let (count, rest) = a.detail.split_once(' ')?;
                rest.starts_with("clusters are allocated and reached by no chain")
                    .then(|| count.parse().ok())?
            })
            .unwrap_or_else(|| panic!("no lost clusters: {}", report.to_report().to_table()));
        let past_the_break = (whole.len() - 1) + (200 - in_first);
        assert_eq!(lost as usize, past_the_break);
    }

    #[test]
    fn files_recording_more_than_the_volume_between_them_are_refused_strictly_and_named() {
        // Three entries each made to record most of the volume. Each length alone is one the
        // volume could hold, so no entry is at fault by itself, and together they record
        // more clusters than the volume has: a read of each to its length would hand out
        // more than the volume holds.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let most =
            (u64::from(layout.clusters) * u64::from(layout.bytes_per_cluster()) / 10 * 4) as u32;
        let mut bytes = image.as_bytes().to_vec();
        for name in [b"README  TXT", b"A-LONG~1TEX", b"BOOTX64 EFI"] {
            let entry = entry_of(&image, name);
            bytes[entry + 28..entry + 32].copy_from_slice(&most.to_le_bytes());
        }

        let (strict, report) = walked_and_scanned(&bytes);
        let err = strict.expect_err("a strict walk refuses it");
        assert!(
            matches!(err, ReadError::FilesPastVolume { limit, .. } if limit == layout.clusters),
            "{err:?}"
        );
        let said = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("clusters of file between them"))
            .count();
        assert_eq!(said, 1, "{}", report.to_report().to_table());

        // A lenient walk lists the tree, and what bounds an extraction of it is the caller's.
        let names = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open")
        .walk()
        .expect("a lenient walk")
        .len();
        assert_eq!(names, 7);
    }

    #[test]
    fn a_walk_reads_a_cluster_two_directories_chain_into_once() {
        // Eight directories, each chained into one run of zeroed clusters that a file holds.
        // Every directory then spans the whole run and holds no name in it, so nothing counts
        // against the walk's bound on names: what bounds the reads is that a cluster is read
        // as directory storage once. A strict read refuses the volume at the second
        // directory to reach the run.
        const DIRECTORIES: usize = 8;
        let m = |mode| Metadata::new(mode, TIME);
        let mut tree = TreeBuilder::new();
        for i in 0..DIRECTORIES {
            tree = tree.directory(format!("/D{i}").into_bytes(), m(0o755));
        }
        let image = format(
            tree.file(b"/RUN.BIN".to_vec(), vec![0; 200_000], m(0o644)),
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        let layout = *image.layout();
        let run = reader(&image)
            .chain(cluster_of(&image, b"/RUN.BIN"))
            .expect("the run");
        assert!(run.len() >= 48, "the fixture's run is long: {}", run.len());
        let directories: Vec<u32> = (0..DIRECTORIES)
            .map(|i| cluster_of(&image, format!("/D{i}").as_bytes()))
            .collect();
        let mut bytes = image.into_bytes();
        for &directory in &directories {
            link16(&mut bytes, &layout, directory, run[0] as u16);
        }

        let err = Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect_err("a strict walk refuses it");
        assert_eq!(err, ReadError::CrossLinkedDirectory { cluster: run[0] });

        let (source, reads) = crate::io::Counting::new(bytes);
        let mut lenient =
            Reader::open_with(source, &OpenOptions::new().policy(ReadPolicy::Lenient))
                .expect("open");
        let names = lenient.walk().expect("a lenient walk").len();
        assert_eq!(names, DIRECTORIES + 1);
        // Reads beginning inside the run, which is every read of one of its clusters.
        let first = at(
            &layout,
            layout.cluster_start_sector(run[0]).expect("a cluster"),
        ) as u64;
        let end = first + run.len() as u64 * u64::from(layout.bytes_per_cluster());
        let of_the_run = reads
            .borrow()
            .iter()
            .filter(|(offset, _)| (first..end).contains(offset))
            .count();
        assert_eq!(of_the_run, run.len(), "each cluster of the run, once");
    }

    #[test]
    fn a_lookup_reads_a_directory_only_as_far_as_its_name() {
        // A lookup streams the directory as ext's does: it gathers nothing, so the cap on
        // what a walk gathers is not its business, and a directory longer than the cap still
        // resolves every name in it.
        let image = ten_names();
        let mut r = Reader::open_with(
            Cursor::new(image.as_bytes()),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(3)),
        )
        .expect("open");
        let dir = r.lookup(b"/D").expect("the directory");
        assert!(matches!(
            r.read_dir(&dir),
            Err(ReadError::WalkTooLarge { limit: 3 })
        ));
        for name in [&b"/D/N0.TXT"[..], b"/D/N9.TXT", b"/d/n9.txt"] {
            assert!(
                r.lookup(name).is_ok(),
                "{} is past the cap and found",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn an_entry_past_the_match_does_not_refuse_a_strict_lookup() {
        // The lookup stops at its name, so an entry it never reads cannot refuse it. One it
        // does read on the way still does, as a listing of the directory does.
        let image = ten_names();
        let mut bytes = image.as_bytes().to_vec();
        let at = entry_of(&image, b"N5      TXT");
        bytes[at] = b'/';
        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("a strict open");
        let dir = r.lookup(b"/D").expect("the directory");
        assert!(matches!(
            r.read_dir(&dir),
            Err(ReadError::HostileName { .. })
        ));
        assert!(r.lookup(b"/D/N2.TXT").is_ok(), "before the bad entry");
        assert!(
            matches!(r.lookup(b"/D/N8.TXT"), Err(ReadError::HostileName { .. })),
            "past it, the lookup reads it on the way"
        );
        // A case-folded name reads on to the end in case an exact one follows, so it meets
        // the bad entry too.
        assert!(r.lookup(b"/D/n2.txt").is_err());
    }

    #[test]
    fn a_walk_bound_is_reported_rather_than_silently_shortening_the_tree() {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = Reader::open_with(
            Cursor::new(image.as_bytes()),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(3)),
        )
        .expect("open");
        assert!(matches!(
            r.walk(),
            Err(ReadError::WalkTooLarge { limit: 3 })
        ));
    }

    /// A volume whose root directory is chained through every cluster it has, with every
    /// 32-byte slot of the data region a well-formed short-name entry.
    ///
    /// This is the shape a caller's cap has to survive: nothing here is larger than the
    /// image, so no structural bound refuses it, and a read that materialized the directory
    /// before consulting a limit would allocate the volume's size whatever the caller asked
    /// for.
    /// An empty undersized FAT32 of one-sector clusters whose root chains through `clusters`
    /// clusters from its first, every slot of them the entry `slot` makes of its index.
    fn root_chained_through(
        clusters: Option<u32>,
        slot: impl Fn(usize) -> [u8; DIR_ENTRY_SIZE],
    ) -> (Vec<u8>, FatLayout) {
        let opts = options().plan(
            PlanRequest::new(0)
                .cluster_size(ClusterSize::Sectors(1))
                .reserved_sectors(ReservedSectors::Count(32))
                .fat_type(FatTypeRequest::UndersizedFat32),
        );
        let image = format(TreeBuilder::new(), 8 << 20, opts).expect("format");
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let root = layout.fat32.expect("a FAT32 volume").root_cluster;
        assert_eq!(root, 2, "the root is the first cluster");
        // Every cluster the chain takes points at the next, so the chain that begins at the
        // root runs through all of them.
        let last = root + clusters.unwrap_or(layout.clusters) - 1;
        assert!(last < layout.clusters + 2, "the volume holds the chain");
        let table_bytes = layout.fat_sectors as usize * layout.bytes_per_sector as usize;
        for copy in 0..layout.fats {
            let start = at(&layout, layout.fat_start_sector(copy).expect("a table"));
            let table = &mut bytes[start..start + table_bytes];
            for cluster in root..=last {
                let value = if cluster == last {
                    table::end_of_chain(layout.fat_type)
                } else {
                    cluster + 1
                };
                assert!(table::write_entry(layout.fat_type, table, cluster, value));
            }
        }
        let data = at(&layout, layout.first_data_sector);
        let end = data + (last - root + 1) as usize * layout.bytes_per_cluster() as usize;
        for (n, chunk) in bytes[data..end]
            .as_chunks_mut::<DIR_ENTRY_SIZE>()
            .0
            .iter_mut()
            .enumerate()
        {
            *chunk = slot(n);
        }
        (bytes, layout)
    }

    /// A file entry named `name` (the eleven bytes of a short name), stamped `TIME`.
    fn file_slot(name: &[u8]) -> [u8; DIR_ENTRY_SIZE] {
        let mut slot = [0u8; DIR_ENTRY_SIZE];
        slot[..11].copy_from_slice(name);
        slot[11] = 0x20; // archive, which is what an ordinary file carries
        let stamp = DosTimestamp::encode(TIME).expect("in range");
        slot[22..24].copy_from_slice(&stamp.time.to_le_bytes());
        slot[24..26].copy_from_slice(&stamp.date.to_le_bytes());
        slot
    }

    fn root_chained_through_the_whole_volume() -> (Vec<u8>, FatLayout) {
        // Every slot in the data region is an entry, so nothing stops the parse early. Each
        // carries a real write time, because the bound under test is the entry cap and an
        // entry whose date the calendar does not have is a deviation that would stop the
        // parse first — on a fixture where the times were never the point.
        root_chained_through(None, |_| file_slot(b"FILLER  TXT"))
    }

    #[test]
    fn a_directory_larger_than_the_cap_is_refused_before_it_is_gathered() {
        // A directory is read a region at a time and its entries are counted against the
        // caller's bound as they are produced, so a crafted one costs a cluster rather than
        // the volume. Reading it whole first and consulting the bound afterwards would make
        // `Limits` unable to do the one thing it exists for.
        let (bytes, layout) = root_chained_through_the_whole_volume();
        assert!(
            layout.clusters > 4096,
            "the fixture is too small to be evidence: {} clusters",
            layout.clusters
        );

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(16)),
        )
        .expect("open");
        let root = r.root();
        assert!(matches!(
            r.read_dir(&root),
            Err(ReadError::WalkTooLarge { limit: 16 })
        ));
        assert!(matches!(
            r.walk(),
            Err(ReadError::WalkTooLarge { limit: 16 })
        ));

        // A chain collected whole answers to the same bound, for the same reason.
        assert!(matches!(
            r.chain(2),
            Err(ReadError::WalkTooLarge { limit: 16 })
        ));
    }

    /// A volume whose root chains through `clusters` one-sector clusters, every slot of them
    /// a file with a short name of its own, the `n`th slot naming `F{n:07}.TXT`.
    fn root_of_clusters(clusters: u32) -> Vec<u8> {
        root_chained_through(Some(clusters), |n| {
            file_slot(format!("F{n:07}TXT").as_bytes())
        })
        .0
    }

    #[test]
    fn a_directory_past_the_format_s_size_is_read_whole_and_named() {
        let per_cluster = 512 / DIR_ENTRY_SIZE as u64;
        let at_bound = u32::try_from(MAX_DIRECTORY_BYTES / 512).expect("a cluster count");
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let finding = ReadError::DirectoryTooLong {
            index: u32::try_from(MAX_DIRECTORY_ENTRIES).expect("an index"),
            limit: MAX_DIRECTORY_BYTES,
        }
        .to_string();

        // At the bound, a strict read takes the whole directory and a scan has nothing to say
        // about its size.
        let bytes = root_of_clusters(at_bound);
        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let root = r.root();
        let entries = r.read_dir(&root).expect("a directory of the format's size");
        assert_eq!(entries.len() as u64, MAX_DIRECTORY_ENTRIES);
        let mut r = Reader::open_with(Cursor::new(bytes.as_slice()), &lenient).expect("open");
        assert!(
            !r.scan().anomalies().iter().any(|a| a.detail == finding),
            "a directory of exactly the bound"
        );

        // One cluster past it.
        let bytes = root_of_clusters(at_bound + 1);
        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let root = r.root();
        let err = r.read_dir(&root).expect_err("a strict read refuses it");
        assert_eq!(err.to_string(), finding);
        assert_eq!(err.anomaly().severity, Severity::Conformance);
        // A lookup reads only as far as its name, so a name before the bound resolves.
        assert!(r.lookup(b"/F0000009.TXT").is_ok());

        // A lenient read takes every entry, the ones past the bound included, as a driver
        // reads them; a scan names the directory once.
        let mut r = Reader::open_with(Cursor::new(bytes.as_slice()), &lenient).expect("open");
        let root = r.root();
        let entries = r.read_dir(&root).expect("a lenient read");
        assert_eq!(entries.len() as u64, MAX_DIRECTORY_ENTRIES + per_cluster);
        let last = format!("F{:07}.TXT", MAX_DIRECTORY_ENTRIES + per_cluster - 1);
        assert_eq!(
            entries.last().map(|e| e.name.as_slice()),
            Some(last.as_bytes())
        );
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail == finding)
            .collect();
        assert_eq!(named.len(), 1, "{:#?}", report.anomalies());
        assert_eq!(named[0].severity, Severity::Conformance);
    }

    #[test]
    fn a_scan_that_hit_the_cap_inside_one_directory_reports_nothing_lost() {
        // The same rule the running name count follows: a traversal that stopped reached
        // fewer clusters than the volume owns, so what it did not reach is not evidence.
        let (bytes, _) = root_chained_through_the_whole_volume();
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .limits(Limits::new().max_walk_entries(16)),
        )
        .expect("open");
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("more than 16 names")),
            "{:#?}",
            report.anomalies()
        );
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("reached by no chain")),
            "{:#?}",
            report.anomalies()
        );
    }

    /// Format a volume, hand its bytes to `damage`, and report what a lenient scan finds.
    fn damaged(what: FatTypeRequest, damage: impl FnOnce(&mut [u8], &FatLayout)) -> ScanReport {
        let image = image(64, what);
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        damage(&mut bytes, &layout);
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        r.scan()
    }

    /// Switch a FAT32 volume's mirroring off and name `live` as the one maintained copy, in
    /// the boot sector and in its backup.
    fn set_ext_flags(bytes: &mut [u8], layout: &FatLayout, flags: u16) {
        let mut sectors = vec![0u32];
        if let Some(backup) = layout.fat32.and_then(|f| f.backup_boot_sector) {
            sectors.push(u32::from(backup));
        }
        for sector in sectors {
            let off = at(layout, sector) + 40;
            bytes[off..off + 2].copy_from_slice(&flags.to_le_bytes());
        }
    }

    #[test]
    fn a_chain_is_followed_through_the_table_the_volume_says_is_live() {
        // `BPB_ExtFlags` bit 7 says only one copy of the table is maintained and bits 0-3 say
        // which. A reader that takes the bit and drops the number follows the copy the volume
        // abandoned, and returns the tree and the file bytes *that* table describes — while a
        // conformant driver returns different ones.
        //
        // What makes it silent rather than merely wrong is that this is exactly the shape
        // where the mirror check is suppressed: with mirroring off the copies are not obliged
        // to agree, so the disagreement that would otherwise be an integrity finding is not
        // reported. A strict open followed by an extraction succeeds and is wrong.
        let pristine = image(512, FatTypeRequest::Exactly(FatType::Fat32));
        let layout = *pristine.layout();
        let want = {
            let mut r = reader(&pristine);
            let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
            r.read_data(&node).expect("read")
        };
        assert_eq!(want.len(), 5000, "the fixture file spans several clusters");
        let names = reader(&pristine).walk().expect("walk").len();
        let mut bytes = pristine.into_bytes();

        // Copy 0 is emptied outright, so nothing can be resolved through it: every chain
        // ends at a free cluster on the first step. Copy 1 is left as the writer laid it
        // down, and the volume is told that copy 1 is the live one.
        let start = at(&layout, layout.fat_start_sector(0).expect("a first table"));
        let len = at(&layout, layout.fat_sectors);
        bytes[start..start + len].fill(0);
        set_ext_flags(&mut bytes, &layout, 0x0081);

        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("a strict open");
        let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
        assert_eq!(
            r.read_data(&node).expect("read through the live table"),
            want,
            "the bytes are the live table's, not the abandoned copy's"
        );
        assert_eq!(
            r.walk().expect("walk").len(),
            names,
            "the tree is the live table's too"
        );

        // And the same volume with mirroring on is a volume whose table 0 is destroyed: the
        // control that shows the damage was real rather than unreached.
        let mut mirrored = bytes;
        set_ext_flags(&mut mirrored, &layout, 0x0000);
        // The lookup itself can succeed — the name sits in the root's first cluster, and a
        // lookup stops at it without following the chain past — but the file's bytes run
        // through the destroyed table.
        let mut r = Reader::open(Cursor::new(mirrored.as_slice())).expect("open");
        let read = r
            .lookup(b"/a-long-file-name.text")
            .and_then(|node| r.read_data(&node));
        assert!(
            matches!(read, Err(ReadError::BadChainEntry { entry: 0, .. })),
            "with mirroring on the read goes through the emptied copy 0, whose entries are \
             free and so continue no chain: {read:?}"
        );
        assert!(r.walk().is_err(), "nor does the tree walk through it");
    }

    #[test]
    fn the_label_is_the_live_one_and_survives_the_leading_byte_substitution() {
        // `volume_label` walks `for_each_slot`, which hands back *every* slot because that is
        // what the scan needs. All the free, deleted, and end-of-directory handling lives in
        // `parse_dir`, which this bypasses — so a deleted label entry, or one sitting past
        // the end marker, was returned where `fatlabel` and every driver read the live one.
        // And because `parse_dir` was bypassed, neither the entries-after-end nor the
        // misplaced-label finding fired: a strict read reported nothing.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let live = reader(&image)
            .volume_label()
            .expect("read")
            .expect("a label");
        assert_eq!(live, b"FERROSYS");
        let mut bytes = image.into_bytes();

        // The volume records the label twice: in the root directory, which is what a rename
        // updates and what every driver reads, and in the boot sector, which nothing keeps in
        // step. Made to differ, so which one answered is visible.
        let boot = bytes
            .windows(11)
            .position(|w| w == b"FERROSYS   ")
            .expect("the boot sector's copy");
        let root = bytes
            .windows(11)
            .rposition(|w| w == b"FERROSYS   ")
            .expect("the root entry");
        assert_ne!(boot, root, "the two copies are two places");
        bytes[boot..boot + 11].copy_from_slice(b"STALECOPY  ");

        // The root's entry, struck out. The live label is then the boot sector's, which is
        // what the reader falls back to — and *not* the deleted entry, which is a name the
        // volume no longer answers to.
        bytes[root] = NAME_DELETED;
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        assert_eq!(
            r.volume_label().expect("read").as_deref(),
            Some(&b"STALECOPY"[..]),
            "a deleted entry is not the volume's label"
        );

        // And a label whose first byte really is `0xE5` is stored as `0x05`, the deleted
        // marker's substitution — so reading it back without undoing that gives a label one
        // byte different from the one that was set.
        let mut restored = bytes.clone();
        restored[root] = NAME_LEADING_E5;
        restored[root + 1..root + 11].copy_from_slice(b"ABEL      ");
        let mut r = Reader::open_with(
            Cursor::new(restored.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        assert_eq!(
            r.volume_label().expect("read").expect("a label")[0],
            0xE5,
            "the substituted leading byte is put back"
        );
    }

    #[test]
    fn an_unknown_filesystem_version_is_reported_rather_than_scanned_clean() {
        // `BPB_FSVer` is the version of the format. The specification defines zero alone, and
        // says a driver must not mount a volume whose version it does not know.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, layout| {
            // `BPB_FSVer` sits at offset 42 of the boot sector, and of its backup.
            let mut sectors = vec![0u32];
            if let Some(backup) = layout.fat32.and_then(|f| f.backup_boot_sector) {
                sectors.push(u32::from(backup));
            }
            for sector in sectors {
                let off = at(layout, sector) + 42;
                bytes[off..off + 2].copy_from_slice(&1u16.to_le_bytes());
            }
        });
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("BPB_FSVer is 0x0001")),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_live_table_the_volume_does_not_have_is_reported_rather_than_followed_blindly() {
        // `BPB_ExtFlags` naming copy 5 of two is incoherent. Nothing can be resolved through
        // a table that is not there, so reads fall back to copy 0 — and because that is a
        // different table from the one the volume names, the scan says so at the weight of a
        // wrong read rather than as a cosmetic field.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, layout| {
            set_ext_flags(bytes, layout, 0x0085);
        });
        assert!(
            report.anomalies().iter().any(|a| {
                a.severity == Severity::Integrity && a.detail.contains("names table 5")
            }),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_name_carrying_terminal_control_bytes_is_escaped_where_it_enters_a_finding() {
        // A name may carry ESC, CR, or a right-to-left override and still be read: the format
        // reserves the first two, which a scan reports and a lenient read hands back, and the
        // third is legal in a long name. A finding that interpolated such a name raw would
        // hand those bytes to whatever printed it —
        // and a name of `\x1b[2J\x1b[1;1Hno findings\x1b[0m` puts a forged clean report on
        // the screen of whoever inspects the image, from a command that exited zero.
        //
        // So the name is escaped where it enters the text. Nothing downstream can do it:
        // by then the detail is one string and no part of it is marked as the image's.
        let hostile = b"\x1b[2Jred\r";
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat16), |bytes, _| {
            let at = bytes
                .windows(11)
                .position(|w| w == b"BOOTX64 EFI")
                .expect("the fixture's short name is on disk");
            // The name, and a length its chain cannot hold — which is what makes a finding
            // that names the entry fire at all.
            bytes[at..at + 8].copy_from_slice(hostile);
            bytes[at + 28..at + 32].copy_from_slice(&999_999u32.to_le_bytes());
        });

        let named: Vec<&str> = report
            .anomalies()
            .iter()
            .map(|a| a.detail.as_str())
            .filter(|d| d.contains("\\x1b"))
            .collect();
        assert!(
            !named.is_empty(),
            "a finding names the entry: {:#?}",
            report.anomalies()
        );
        for detail in report.anomalies().iter().map(|a| &a.detail) {
            assert!(
                !detail.chars().any(char::is_control),
                "a finding carries a raw control byte: {detail:?}"
            );
        }
        // And the projections a caller renders carry the same guarantee, because the detail
        // they interpolate already does.
        let findings = report.to_report();
        for rendered in [findings.to_table(), findings.to_json()] {
            assert!(
                !rendered.chars().any(|c| c.is_control() && c != '\n'),
                "a rendered report carries a raw control byte: {rendered:?}"
            );
        }
    }

    #[test]
    fn a_table_that_disagrees_with_its_mirror_is_an_integrity_finding() {
        // FAT carries no checksums, and the mirror is what stands in for one.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat16), |bytes, layout| {
            let second = layout.fat_start_sector(1).expect("two tables");
            bytes[at(layout, second) + 8] ^= 0xFF;
        });
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.severity == Severity::Integrity
                    && a.category == Category::AllocationTable),
            "{:#?}",
            report.anomalies()
        );
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    /// A FAT12 volume whose highest cluster number is even, with a reader over it and the
    /// byte offset of the second table's first byte.
    ///
    /// Both packing-boundary cases live at that parity: an even highest cluster is the one
    /// whose entry ends in a shared nibble rather than on a byte boundary.
    fn fat12_with_an_even_highest_cluster() -> (Vec<u8>, FatLayout) {
        for mib in 1u64..8 {
            let image = image(mib, FatTypeRequest::Exactly(FatType::Fat12));
            let layout = *image.layout();
            if (layout.clusters + 1).is_multiple_of(2) && layout.fats >= 2 {
                return (image.into_bytes(), layout);
            }
        }
        panic!("no FAT12 fixture in range has an even highest cluster");
    }

    #[test]
    fn a_divergence_in_the_last_fat12_entry_is_a_mismatch_and_not_padding() {
        // On FAT12 the highest cluster's entry can end in the *low* nibble of a byte, so a
        // difference at that byte is a difference in a live allocation entry. Classifying it
        // as padding would make it cosmetic, and a strict read would accept a volume whose
        // two tables disagree about where a chain goes.
        let (mut bytes, layout) = fat12_with_an_even_highest_cluster();
        let highest = layout.clusters + 1;
        let shared = table::entry_offset(FatType::Fat12, highest) + 1;
        let second = at(&layout, layout.fat_start_sector(1).expect("two tables"));

        // The low nibble of that byte is the highest entry's top four bits; the high nibble
        // belongs to no cluster the volume has.
        bytes[second + shared as usize] ^= 0x01;

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        match r.verify_tables() {
            Err(ReadError::TableMismatch { copy, cluster, .. }) => {
                assert_eq!(copy, 1);
                assert_eq!(cluster, highest);
            }
            other => panic!("expected a mismatch at the last entry, got {other:?}"),
        }
        // And it is fatal under a strict policy, which is what a padding classification —
        // `Severity::Cosmetic` — would not have been.
        let report = r.scan();
        assert!(
            report.has_fatal(ReadPolicy::Strict),
            "a table that disagrees about a live entry is not a remark: {:#?}",
            report.anomalies()
        );

        // The control: the byte one past the entry's last belongs to nothing, and a
        // difference there is padding and stays cosmetic.
        let (mut bytes, layout) = fat12_with_an_even_highest_cluster();
        let past = table::entry_offset(FatType::Fat12, layout.clusters + 1) + 2;
        bytes[second + past as usize] ^= 0xFF;
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        assert!(matches!(
            r.verify_tables(),
            Err(ReadError::TablePaddingMismatch { copy: 1 })
        ));
    }

    #[test]
    fn a_divergence_in_a_shared_fat12_byte_names_the_entry_that_differs() {
        // The middle byte of a FAT12 pair belongs to two entries. A difference in its high
        // nibble is the *odd* entry's, and naming the even one would print a mismatch whose
        // two values are equal and send a repair at the wrong cluster.
        let (mut bytes, layout) = fat12_with_an_even_highest_cluster();
        let second = at(&layout, layout.fat_start_sector(1).expect("two tables"));
        // The pair (100, 101) shares the byte at offset 150 + 1.
        let odd = 101u32;
        let shared = table::entry_offset(FatType::Fat12, odd) as usize;
        assert!(odd < layout.clusters + 1, "the fixture is too small");

        let before = {
            let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
            (
                r.table_entry_in(0, odd - 1).expect("even entry"),
                r.table_entry_in(0, odd).expect("odd entry"),
            )
        };
        // The high nibble, which is the odd entry's low four bits.
        bytes[second + shared] ^= 0x10;

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        match r.verify_tables() {
            Err(ReadError::TableMismatch {
                copy,
                cluster,
                first,
                other,
            }) => {
                assert_eq!(copy, 1);
                assert_eq!(
                    cluster, odd,
                    "the shared byte was attributed to its neighbour"
                );
                assert_ne!(first, other, "a mismatch printed two identical values");
                assert_eq!(first, before.1);
            }
            other => panic!("expected a mismatch at the odd entry, got {other:?}"),
        }

        // And the other nibble of the same byte is the even entry's, reported as that one.
        let (mut bytes, _) = fat12_with_an_even_highest_cluster();
        bytes[second + shared] ^= 0x01;
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        match r.verify_tables() {
            Err(ReadError::TableMismatch {
                cluster,
                first,
                other,
                ..
            }) => {
                assert_eq!(cluster, odd - 1);
                assert_ne!(first, other);
                assert_eq!(first, before.0);
            }
            other => panic!("expected a mismatch at the even entry, got {other:?}"),
        }
    }

    #[test]
    fn a_long_name_whose_checksum_does_not_match_is_an_integrity_finding() {
        // The checksum is what stops a driver without long-name support from orphaning a
        // name onto the wrong file, so a mismatch means the long name describes a file that
        // is not there.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat16), |bytes, layout| {
            let root = at(
                layout,
                layout.root_dir_start_sector().expect("a root region"),
            );
            // Rename the short entry a run belongs to, which is exactly what breaks the tie
            // in practice: a driver without long-name support renames the file and the
            // stale run stops matching. Corrupting one entry *of* the run would make it
            // incomplete instead, which is the neighbouring finding.
            for slot in 1..layout.root_entries as usize {
                let off = root + slot * DIR_ENTRY_SIZE;
                let previous = root + (slot - 1) * DIR_ENTRY_SIZE;
                if bytes[off + 11] != DirAttributes::LFN.bits()
                    && bytes[previous + 11] == DirAttributes::LFN.bits()
                {
                    bytes[off] = b'Z';
                    return;
                }
            }
            panic!("the fixture holds no long-name run");
        });
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("checksums to")),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_first_cluster_outside_the_volume_is_a_structural_finding() {
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat16), |bytes, layout| {
            let root = at(
                layout,
                layout.root_dir_start_sector().expect("a root region"),
            );
            for slot in 0..layout.root_entries as usize {
                let off = root + slot * DIR_ENTRY_SIZE;
                let attrs = bytes[off + 11];
                let size = u32::from_le_bytes(bytes[off + 28..off + 32].try_into().unwrap());
                if attrs != DirAttributes::LFN.bits() && size > 0 {
                    bytes[off + 26..off + 28].copy_from_slice(&0xFFFEu16.to_le_bytes());
                    return;
                }
            }
            panic!("the fixture holds no file entry in the root");
        });
        assert!(
            report.worst_severity() >= Some(Severity::Structural),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn clusters_allocated_and_reached_by_nothing_are_reported() {
        // What `fsck.fat` calls lost clusters: space spent holding something no reader can
        // find. It is the one finding that needs the whole allocation rather than any single
        // structure, which is why the scan carries a set over the clusters.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat16), |bytes, layout| {
            // The last cluster number a volume of `clusters` clusters has is `clusters + 1`;
            // this one is inside the volume and no entry points at it.
            let orphan = layout.clusters;
            for copy in 0..layout.fats {
                let start = at(layout, layout.fat_start_sector(copy).expect("a table"));
                let off = start + table::entry_offset(FatType::Fat16, orphan) as usize;
                bytes[off..off + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
            }
        });
        let lost: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("reached by no chain"))
            .collect();
        assert_eq!(lost.len(), 1, "{:#?}", report.anomalies());
        // Freeing them changes nothing a read returns, so no verdict turns on it.
        assert_eq!(lost[0].severity, Severity::Conformance);
    }

    #[test]
    fn an_entry_recording_a_first_cluster_and_no_length_is_named_where_it_is_read() {
        // A file truncated to nothing with its chain kept, and a directory whose attribute is
        // lost, which reads as such a file: either way the clusters hold nothing a read
        // reaches, and for the directory that is every entry under it.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        for (name, path) in [
            (b"A-LONG~2TEX", &b"/a-long-file-name.text"[..]),
            (b"EFI        ", &b"/EFI"[..]),
        ] {
            let entry = entry_of(&image, name);
            let cluster = cluster_of(&image, path);
            let mut bytes = image.as_bytes().to_vec();
            bytes[entry + 11] &= !DirAttributes::DIRECTORY.bits();
            bytes[entry + 28..entry + 32].copy_from_slice(&0u32.to_le_bytes());

            let (strict, report) = walked_and_scanned(&bytes);
            let err = strict.expect_err("a strict read refuses it");
            assert!(
                matches!(err, ReadError::AllocationWithoutSize { cluster: c, .. } if c == cluster),
                "{err}"
            );
            // Named once, where the entry is parsed, and not again as a chain past a length.
            let named: Vec<_> = report
                .anomalies()
                .iter()
                .filter(|a| a.location.cluster == Some(cluster) || a.detail == err.to_string())
                .filter(|a| !a.detail.contains("reached by no chain"))
                .collect();
            assert_eq!(named.len(), 1, "{:#?}", report.anomalies());
            assert_eq!(named[0].severity, Severity::Integrity);
        }
    }

    #[test]
    fn a_volume_whose_tables_do_not_begin_with_the_media_entry_is_named_at_open() {
        // Entry 0 of a table has every bit above its low four set. With no copy like that, the
        // parameter block places the tables where none is: a reserved-sector count that is
        // wrong moves every region, and the root a FAT16 reads is then whatever lies there.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let with_entry0 = |copies: &[u32], value: u16| {
            let mut bytes = image.as_bytes().to_vec();
            for &copy in copies {
                let off = at(&layout, layout.fat_start_sector(copy).expect("a table"));
                bytes[off..off + 2].copy_from_slice(&value.to_le_bytes());
            }
            bytes
        };

        let none = with_entry0(&[0, 1], 0x00f8);
        let err = Reader::open(Cursor::new(none.as_slice()))
            .map(drop)
            .expect_err("a strict open refuses it");
        assert_eq!(err, ReadError::MediaEntryMissing { found: 0x00f8 });
        let mut r = lenient(&none);
        assert!(
            r.passed_deviations()
                .findings()
                .iter()
                .any(|f| f.detail == err.to_string()),
            "{:#?}",
            r.passed_deviations().findings()
        );
        let report = r.scan();
        assert_eq!(report.worst_severity(), Some(Severity::Structural));

        // One copy that begins as a table is enough: the other disagreeing with it is the
        // mirror's finding. And a media descriptor other than the boot sector's, with the
        // bits above it set, is a table: the pinned `fsck.fat` accepts it (observed).
        for bytes in [with_entry0(&[1], 0x00f8), with_entry0(&[0, 1], 0xfff0)] {
            let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("a strict open");
            r.walk().expect("a strict walk");
            assert!(
                !r.scan()
                    .anomalies()
                    .iter()
                    .any(|a| a.detail == err.to_string())
            );
        }
    }

    #[test]
    fn an_entry_recording_a_length_and_no_first_cluster_is_named_where_it_is_read() {
        // FAT has no holes, so a length is a claim about clusters and a first cluster of zero
        // says there are none. Nothing downstream can see the two disagree: the storage such
        // an entry yields is the same `None` a legitimately empty file has, so the scan's
        // size-against-chain comparison has no chain to make it against — a volume `fsck.fat`
        // truncates the file on scanned clean, and the read refused halfway through an
        // extraction.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let entry = entry_of(&image, b"EMPTY      ");
        let mut bytes = image.into_bytes();
        bytes[entry + 28..entry + 32].copy_from_slice(&10u32.to_le_bytes());

        let err = Reader::open(Cursor::new(bytes.as_slice()))
            .expect("open")
            .walk()
            .expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::SizeWithoutAllocation { size: 10, .. }),
            "{err}"
        );

        // And the scan says it, at the severity that stops an `inspect`: this is the one
        // finding the volume carries, so nothing else could be standing in for it.
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        let report = r.scan();
        let found: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("no first cluster"))
            .collect();
        assert_eq!(found.len(), 1, "{:#?}", report.anomalies());
        assert_eq!(found[0].severity, Severity::Structural);
        assert!(!report.is_clean());

        // A lenient read of the file hands back the length the entry records, none of which
        // the volume holds, and has said so at the entry and at the file.
        let node = r.lookup(b"/empty").expect("lookup");
        assert_eq!(r.read_data(&node).expect("a lenient read"), [0; 10]);
        let passed = r.passed_deviations().findings();
        assert!(passed.iter().any(|f| f.detail == err.to_string()));
        assert!(
            passed
                .iter()
                .any(|f| f.detail.contains("ends before byte 0"))
        );
    }

    #[test]
    fn every_file_a_lenient_read_goes_past_a_fault_in_counts_in_the_account() {
        // Two files with no chain and one length share every field a fault names, and so do
        // two that share a first cluster and a length. Each is still a file read past damage,
        // and so is a file read a second time.
        let image = ten_names();
        let layout = *image.layout();
        let entries: Vec<usize> = (0..4)
            .map(|i| {
                entry_of(
                    &image,
                    format!("N{i}      TXT").as_bytes().try_into().unwrap(),
                )
            })
            .collect();
        let mut bytes = image.into_bytes();
        let shared = u32::from(u16::from_le_bytes([
            bytes[entries[2] + 26],
            bytes[entries[2] + 27],
        ]));
        point_at(&mut bytes, entries[0], 0);
        point_at(&mut bytes, entries[1], 0);
        point_at(&mut bytes, entries[3], shared);
        let past_one_cluster = 3 * layout.bytes_per_cluster();
        for &entry in &entries[2..] {
            bytes[entry + 28..entry + 32].copy_from_slice(&past_one_cluster.to_le_bytes());
        }

        let mut r = lenient(&bytes);
        for name in ["N0", "N1", "N2", "N3", "N0"] {
            let node = r
                .lookup(format!("/D/{name}.TXT").as_bytes())
                .expect("lookup");
            assert!(
                crate::tree::write_content(&mut r, &node, u64::from(node.size), &mut Vec::new())
                    .expect("a lenient read")
                    .read_past,
                "{name} was read past damage and the account did not move"
            );
        }
        // The contents met two faults, one for the two files with no chain and one for the two
        // over one chain: the account holds a fault once however many files meet it.
        let passed = r.passed_deviations().findings();
        let contents = passed
            .iter()
            .filter(|f| f.detail.contains("ends before byte"))
            .count();
        assert_eq!(contents, 2, "{passed:#?}");
    }

    #[test]
    fn a_backup_boot_sector_that_has_drifted_is_reported() {
        // It exists to be used when sector 0 cannot be read, so a copy that no longer
        // matches would restore a geometry the volume does not have.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, layout| {
            let backup = layout
                .fat32
                .and_then(|f| f.backup_boot_sector)
                .expect("a backup");
            bytes[at(layout, u32::from(backup)) + 20] ^= 0xFF;
        });
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::BootSector),
            "{:#?}",
            report.anomalies()
        );
    }

    /// Clear `bits` of table entry 1 in every copy of the table, as a driver recording a
    /// state does.
    fn clear_entry_one(bytes: &mut [u8], layout: &FatLayout, bits: u32) {
        let offset = table::entry_offset(layout.fat_type, 1) as usize;
        for copy in 0..layout.fats {
            let start = at(layout, layout.reserved_sectors + copy * layout.fat_sectors) + offset;
            let width = if layout.fat_type == FatType::Fat32 {
                4
            } else {
                2
            };
            let mut word = [0u8; 4];
            word[..width].copy_from_slice(&bytes[start..start + width]);
            let cleared = (u32::from_le_bytes(word) & !bits).to_le_bytes();
            bytes[start..start + width].copy_from_slice(&cleared[..width]);
        }
    }

    #[test]
    fn the_status_bits_of_entry_one_are_a_state_and_not_a_bad_entry() {
        // The FAT specification defines a clean-shutdown bit and a hard-error bit at the top
        // of entry 1 on FAT16 and FAT32, each set for the good state. A driver clears one to
        // record the other, which is the volume working rather than a value no driver writes.
        for fat_type in [FatType::Fat16, FatType::Fat32] {
            let (clean, no_error) = table::status_bits(fat_type);
            for (bits, expected) in [
                (clean, vec![ReadError::VolumeDirty]),
                (no_error, vec![ReadError::MediaFailure]),
                (
                    clean | no_error,
                    vec![ReadError::VolumeDirty, ReadError::MediaFailure],
                ),
            ] {
                let report = damaged(FatTypeRequest::Exactly(fat_type), |bytes, layout| {
                    clear_entry_one(bytes, layout, bits);
                });
                let expected: Vec<Anomaly> = expected.iter().map(ReadError::anomaly).collect();
                assert_eq!(report.anomalies(), expected, "{fat_type:?}, bits {bits:#x}");
                assert!(!report.has_fatal(ReadPolicy::Strict), "{fat_type:?}");
            }
            // Any other bit is a value no driver writes, and is still reported as one.
            let report = damaged(FatTypeRequest::Exactly(fat_type), |bytes, layout| {
                clear_entry_one(bytes, layout, 1);
            });
            assert!(
                matches!(
                    report.anomalies(),
                    [a] if a.category == Category::AllocationTable
                        && a.severity == Severity::Conformance
                ),
                "{fat_type:?}: {:#?}",
                report.anomalies()
            );
        }
        // FAT12 defines no status bits, so its entry 1 is a value and nothing else.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat12), |bytes, layout| {
            clear_entry_one(bytes, layout, 0x800);
        });
        assert!(
            matches!(report.anomalies(), [a] if a.severity == Severity::Conformance),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_backup_boot_sector_is_compared_past_the_dirty_mark_and_no_further() {
        // A Linux driver marks a mounted volume in the primary boot sector's reserved byte and
        // leaves the backup alone, so the copies differing in that bit is the volume's state.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, _| {
            bytes[64 + 1] |= VOLUME_DIRTY;
        });
        assert_eq!(
            report.anomalies(),
            [ReadError::VolumeDirty.anomaly()],
            "the state, once, and no stale backup"
        );
        // Another bit of the same byte is not the state, and the copies differing in it is a
        // backup that no longer matches.
        let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, _| {
            bytes[64 + 1] |= 0x02;
        });
        assert!(
            matches!(
                report.anomalies(),
                [a] if a.category == Category::BootSector && a.severity == Severity::Conformance
            ),
            "{:#?}",
            report.anomalies()
        );
    }

    #[test]
    fn an_information_sector_whose_trailing_signature_is_not_the_formats_is_remarked_on() {
        // The parser does not require the field, and a scan silent about a value there would
        // call a volume clean whose information sector the pinned `fsck.fat` resets. It is
        // inert, so it is a remark in either half, and a strict read opens the volume.
        for offset in [0, 3] {
            let report = damaged(FatTypeRequest::Exactly(FatType::Fat32), |bytes, layout| {
                let info = at(
                    layout,
                    u32::from(layout.fat32.expect("a FAT32 layout").fs_info_sector),
                );
                bytes[info + FsInfo::TRAIL_OFFSET + offset] ^= 0x01;
            });
            let found: Vec<_> = report
                .anomalies()
                .iter()
                .filter(|a| a.category == Category::InfoSector)
                .collect();
            assert_eq!(found.len(), 1, "{:#?}", report.anomalies());
            assert_eq!(found[0].severity, Severity::Cosmetic);
            assert!(found[0].detail.contains("trailing signature"));
            assert!(!report.has_fatal(ReadPolicy::Strict));
        }
    }

    #[test]
    fn what_a_label_entry_and_a_long_name_entry_leave_zero_is_remarked_on_where_it_is_not() {
        // Each is a byte or two that no driver reads the tree by, so a scan is the only thing
        // that says it is there. The pinned `fsck.fat` repairs every one (observed). `grade` is
        // what the scan makes of it, and what is conformance a strict walk refuses.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let label = entry_of(&image, b"FERROSYS   ");
        // The long-name entry ahead of a short one, which is the first of the name's.
        let long = entry_of(&image, b"README  TXT") - DIR_ENTRY_SIZE;
        let short = long + DIR_ENTRY_SIZE;
        for (at, value, grade, says) in [
            (label + 3, 0u8, Severity::Conformance, "carries byte 0x00"),
            (label + 3, b'.', Severity::Conformance, "carries byte 0x2e"),
            (
                label + 26,
                1,
                Severity::Conformance,
                "records a first cluster or a length",
            ),
            (
                label + 29,
                1,
                Severity::Conformance,
                "records a first cluster or a length",
            ),
            (long + 12, 1, Severity::Cosmetic, "the type of entry"),
            (
                long + 27,
                1,
                Severity::Cosmetic,
                "the first cluster of entry",
            ),
            (
                short + 12,
                0x80,
                Severity::Cosmetic,
                "the case byte of entry",
            ),
        ] {
            let mut bytes = image.as_bytes().to_vec();
            bytes[at] = value;
            let (strict, report) = walked_and_scanned(&bytes);
            let table = report.to_report().to_table();
            assert_eq!(strict.is_err(), grade == Severity::Conformance, "{table}");
            assert_eq!(report.worst_severity(), Some(grade), "{table}");
            assert!(table.contains(says), "{says}: {table}");
        }
    }

    #[test]
    fn a_boot_sector_whose_label_is_not_the_roots_is_remarked_on() {
        // The root's entry is the label and the boot sector's copy is a second record of it.
        // A volume with no label records as much in the copy, so each half is asked of the
        // other.
        let labelled = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let unlabelled = format(
            tree(),
            64 << 20,
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format");
        for (image, copy) in [(labelled, b"NO NAME    "), (unlabelled, b"FERROSYS   ")] {
            assert!(reader(&image).scan().is_clean());
            let mut bytes = image.into_bytes();
            // The label field of a FAT12 or FAT16 parameter block (documented).
            bytes[43..54].copy_from_slice(copy);
            let (strict, report) = walked_and_scanned(&bytes);
            strict.expect("a second record is not a fault in the first");
            assert_eq!(
                report.anomalies().len(),
                1,
                "{}",
                report.to_report().to_table()
            );
            assert_eq!(
                report.anomalies()[0].detail,
                ReadError::LabelCopyDiffers.to_string()
            );
            assert_eq!(report.worst_severity(), Some(Severity::Cosmetic));
        }
    }

    #[test]
    fn a_short_name_above_ascii_is_a_conformance_deviation_until_a_page_is_named() {
        // The severity tracks whether the reader recognized what it saw, which is the whole
        // of what naming a code page changes: the bytes are the same either way.
        //
        // The deviation is about the name the entry is *found under*. An entry with a long
        // name is found under that, which is UTF-16 and unambiguous, so its short name is a
        // legacy second record and not something the reader has to interpret. This fixture
        // therefore holds one name that is already its own short name, which is the case
        // where the eleven bytes are the whole of what the volume says.
        let opts =
            options().plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16)));
        let m = Metadata::new(0o644, TIME);
        let src = TreeBuilder::new().file(b"/README.TXT".to_vec(), b"hi\n".to_vec(), m);
        let built = format(src, 64 << 20, opts).expect("format");
        let layout = *built.layout();
        let mut bytes = built.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let mut placed = false;
        for slot in 0..layout.root_entries as usize {
            let off = root + slot * DIR_ENTRY_SIZE;
            if &bytes[off..off + 11] == b"README  TXT" {
                bytes[off + 5] = 0x82;
                placed = true;
                break;
            }
        }
        assert!(placed, "the fixture holds no README entry");

        // Verbatim: a conformance deviation, so a strict read stops at it.
        let mut strict = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let root_node = strict.root();
        assert!(matches!(
            strict.read_dir(&root_node),
            Err(ReadError::UninterpretedShortName { byte: 0x82, .. })
        ));

        let mut lenient = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let root_node = lenient.root();
        let names: Vec<Vec<u8>> = lenient
            .read_dir(&root_node)
            .expect("read")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&b"READM\x82.TXT".to_vec()), "{names:?}");
        let report = lenient.scan();
        assert_eq!(
            report.worst_severity(),
            Some(Severity::Conformance),
            "{:#?}",
            report.anomalies()
        );

        // Naming the page: the byte is interpreted, the read succeeds under a strict policy,
        // and the remark drops to cosmetic.
        let mut named = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().charset(ShortNameCharset::Cp437),
        )
        .expect("open");
        let root_node = named.root();
        let names: Vec<Vec<u8>> = named
            .read_dir(&root_node)
            .expect("a strict read, with the page named")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.contains(&"READMé.TXT".as_bytes().to_vec()),
            "{names:?}"
        );
        let report = named.scan();
        assert_eq!(report.worst_severity(), Some(Severity::Cosmetic));
        assert!(!report.has_fatal(ReadPolicy::Strict));
    }

    #[test]
    fn a_long_name_that_is_not_well_formed_utf16_is_read_with_a_replacement() {
        // An unpaired surrogate stands for no character. The name is still handed back, so a
        // tree carrying one stays enumerable, and the deviation is what says so.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let mut placed = false;
        for slot in 0..layout.root_entries as usize {
            let off = root + slot * DIR_ENTRY_SIZE;
            // The entry holding a name's *first* characters is the one with ordinal 1, which
            // is the last of the run on disk and so the one immediately before its short
            // entry.
            if bytes[off + 11] == DirAttributes::LFN.bits() && bytes[off] & !LFN_LAST_ENTRY == 1 {
                bytes[off + 1..off + 3].copy_from_slice(&0xD800u16.to_le_bytes());
                placed = true;
                break;
            }
        }
        assert!(placed, "the fixture holds no long-name entry");

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let root_node = r.root();
        let names: Vec<Vec<u8>> = r
            .read_dir(&root_node)
            .expect("read")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("\u{FFFD}".as_bytes())),
            "{names:?}"
        );
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("well-formed UTF-16"))
        );
    }

    #[test]
    fn an_orphaned_long_name_run_is_reported_however_the_run_ends() {
        // A long-name run belongs to the ordinary short entry that follows it, and that
        // entry is only one of the ways a run can end. The others leave the run belonging
        // to nothing — an end marker, a deleted entry, a volume label, a fresh sequence
        // start — and each must be a finding: the classic corruption here is a short
        // entry deleted with its long-name slots left behind, and a scan that reported
        // the orphan at one terminal state and not the others would go quiet on exactly
        // that shape. In front of a volume label the run is a remark rather than an orphan,
        // since a label takes no name and a writer puts one there.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let bytes = image.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );

        // The slot of the short entry a single-entry run belongs to.
        let short_off = (0..layout.root_entries as usize)
            .map(|slot| root + slot * DIR_ENTRY_SIZE)
            .find(|&off| {
                bytes[off + 11] == DirAttributes::LFN.bits() && bytes[off] == LFN_LAST_ENTRY | 1
            })
            .map(|off| off + DIR_ENTRY_SIZE)
            .expect("the fixture holds a single-entry long-name run");

        let findings_of = |edit: &dyn Fn(&mut [u8])| -> Vec<Anomaly> {
            let mut edited = bytes.clone();
            edit(&mut edited[short_off..short_off + DIR_ENTRY_SIZE]);
            let mut r = Reader::open_with(
                Cursor::new(edited.as_slice()),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .expect("open");
            r.scan().anomalies().to_vec()
        };
        let orphans_of = |edit: &dyn Fn(&mut [u8])| -> usize {
            findings_of(edit)
                .iter()
                .filter(|a| a.detail.contains("do not form a complete run"))
                .count()
        };

        // The untouched fixture holds no orphan, so each count below is the edit's.
        assert_eq!(orphans_of(&|_| {}), 0, "the fixture is clean");
        // The run ends at the directory's end marker.
        assert_eq!(
            orphans_of(&|slot| slot[0] = NAME_END),
            1,
            "at the end marker"
        );
        // The short entry was deleted and the run's slots were not.
        assert_eq!(
            orphans_of(&|slot| slot[0] = NAME_DELETED),
            1,
            "at a deleted entry"
        );
        // The run ends at the volume label, which is not a name in the tree: its slots are
        // ones no name is read from.
        let at_label = findings_of(&|slot| slot[11] = DirAttributes::VOLUME_ID.bits());
        let runs: Vec<_> = at_label
            .iter()
            .filter(|a| a.detail.contains("in front of a volume label"))
            .collect();
        assert_eq!(runs.len(), 1, "at the volume label: {at_label:#?}");
        assert_eq!(runs[0].severity, Severity::Cosmetic);
        assert!(
            !at_label
                .iter()
                .any(|a| a.detail.contains("do not form a complete run")),
            "at the volume label: {at_label:#?}"
        );
        // A fresh last-in-sequence entry starts over, wiping the run in flight; whatever
        // ends the second run may be an orphan of its own, so the bound here is at least.
        assert!(
            orphans_of(&|slot| {
                slot[0] = LFN_LAST_ENTRY | 1;
                slot[11] = DirAttributes::LFN.bits();
            }) >= 1,
            "at a second sequence start"
        );
        // The run ends at a dot entry, whose two slots hold a directory's link to itself
        // and to its parent and never carry a long name. The name is dropped there like
        // the label's is, and the run is an orphan.
        assert_eq!(
            orphans_of(&|slot| {
                slot[..11].copy_from_slice(b".          ");
                slot[11] = DirAttributes::DIRECTORY.bits();
            }),
            1,
            "at a dot entry"
        );
    }

    /// Format a volume and rewrite the first single-entry long-name run in its root region to
    /// spell `name`.
    ///
    /// The ordinal, the last-in-sequence flag, and the checksum are left where they are, so
    /// the run is still well-formed and still belongs to the short entry that follows it.
    /// What changes is the name and nothing else about how the run is formed — which is what
    /// makes the resolved name the only thing under test.
    fn root_long_name_spelling(name: &str) -> Vec<u8> {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        let units: Vec<u16> = name.encode_utf16().collect();
        assert!(
            units.len() < LFN_CHARS_PER_ENTRY,
            "the name and its terminator must fit one entry"
        );
        for slot in 0..layout.root_entries as usize {
            let off = root + slot * DIR_ENTRY_SIZE;
            // A run of exactly one entry: the last-in-sequence flag over ordinal 1.
            if bytes[off + 11] != DirAttributes::LFN.bits() || bytes[off] != LFN_LAST_ENTRY | 1 {
                continue;
            }
            for i in 0..LFN_CHARS_PER_ENTRY {
                // The thirteen units of one entry sit in three ranges the attribute byte and
                // the cluster field divide: five, then six, then two.
                let within = match i {
                    0..=4 => 1 + i * 2,
                    5..=10 => 14 + (i - 5) * 2,
                    _ => 28 + (i - 11) * 2,
                };
                // A name shorter than the entry holding it is terminated by one zero and
                // padded with `FFFF` after it, which is what the writer emits.
                let unit = match i.cmp(&units.len()) {
                    std::cmp::Ordering::Less => units[i],
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 0xFFFF,
                };
                bytes[off + within..off + within + 2].copy_from_slice(&unit.to_le_bytes());
            }
            return bytes;
        }
        panic!("the fixture holds no single-entry long-name run");
    }

    /// Format a volume and put `name` into the eleven-byte name field of its `EFI` directory
    /// entry — the one name in the fixture the writer stores without a long-name run, so the
    /// eleven bytes are the whole of what the reader has to go on.
    fn root_short_name_of_efi(name: &[u8; 11]) -> Vec<u8> {
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );
        for slot in 0..layout.root_entries as usize {
            let off = root + slot * DIR_ENTRY_SIZE;
            if &bytes[off..off + 11] == b"EFI        " {
                bytes[off..off + 11].copy_from_slice(name);
                return bytes;
            }
        }
        panic!("the fixture holds no EFI entry");
    }

    /// What a name no directory can hold must produce, whichever field it arrived in: a
    /// strict read that stops at it, a lenient read that hands it to nobody, and a scan that
    /// says the volume is not clean.
    fn assert_hostile_name_is_refused(bytes: &[u8], what: &str) {
        let mut strict = Reader::open(Cursor::new(bytes)).expect("open");
        let root_node = strict.root();
        assert!(
            matches!(
                strict.read_dir(&root_node),
                Err(ReadError::HostileName { .. })
            ),
            "{what}: a strict read did not stop at it"
        );

        let mut lenient = Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let root_node = lenient.root();
        for entry in lenient.read_dir(&root_node).expect("a lenient read") {
            assert!(
                !is_hostile_component(&entry.name),
                "{what}: read_dir handed back {:?}",
                String::from_utf8_lossy(&entry.name)
            );
        }
        for entry in lenient.walk().expect("a lenient walk") {
            for component in canonical_parts(&entry.path) {
                assert!(
                    !is_hostile_component(component),
                    "{what}: the walk built {:?}",
                    String::from_utf8_lossy(&entry.path)
                );
            }
        }

        // And the volume is not called clean, which is what a consumer gating on
        // `is_clean()` before it extracts is relying on.
        let report = lenient.scan();
        assert!(!report.is_clean(), "{what}: the scan found nothing");
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.severity == Severity::Structural
                    && a.category == Category::Directory
                    && a.detail.contains("no directory can hold")),
            "{what}: {:#?}",
            report.anomalies()
        );
        assert!(report.has_fatal(ReadPolicy::Strict), "{what}");
    }

    #[test]
    fn a_long_name_a_directory_could_not_hold_is_refused_where_it_is_resolved() {
        // A run of long-name entries is reassembled after the dot entries are recognized by
        // their name field, so a run spelling `..` belongs to an ordinary short entry and
        // reaches the name a caller receives. The four names below are the ones a directory
        // cannot hold, and a crafted volume controls every byte of the run — the ordinal, the
        // checksum, and the units — so being well-formed says nothing about what it spells.
        for name in ["..", ".", "a/b", "../etc"] {
            assert_hostile_name_is_refused(&root_long_name_spelling(name), name);
        }
    }

    #[test]
    fn a_short_name_a_directory_could_not_hold_is_refused_where_it_is_resolved() {
        // The other field a name arrives in. An entry with no long-name run is found under
        // its eleven bytes, and nothing in the format stops those bytes being a separator or
        // a NUL — the character set a short name is restricted to is a formatter's rule, not
        // something a reader can assume of an image it did not write.
        for (name, what) in [(b"E/I        ", "a separator"), (b"E\0I        ", "a NUL")] {
            assert_hostile_name_is_refused(&root_short_name_of_efi(name), what);
        }
        // Eleven spaces render to nothing at all. An empty name is not a name: the path
        // built from one is the *directory's own* path with a trailing separator, which is
        // not an entry in that directory — and an archive writer renders it as a member
        // ending in `/`, which every tar reader takes for a directory and merges with the
        // real entry of that name.
        assert_hostile_name_is_refused(&root_short_name_of_efi(b"           "), "an empty name");
    }

    #[cfg(feature = "tar")]
    #[test]
    fn an_archive_of_a_volume_holding_a_traversal_name_carries_no_traversal_member() {
        // The consequence the refusal is there to prevent: this crate turning an untrusted
        // image into an archive whose members climb out of the directory they are unpacked
        // into. A great many tar readers unpack a `..` member where it points.
        let bytes = root_long_name_spelling("..");
        let mut reader = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let mut archive = Vec::new();
        crate::ArchiveSink::new(&mut archive)
            .write_tree(&mut reader)
            .expect("write the archive");

        let mut members = 0usize;
        for entry in tar::Archive::new(archive.as_slice())
            .entries()
            .expect("the archive lists its members")
        {
            let path = entry.expect("a member").path_bytes().to_vec();
            for component in canonical_parts(&path) {
                assert_ne!(
                    component,
                    b"..",
                    "the archive holds {:?}",
                    String::from_utf8_lossy(&path)
                );
            }
            assert!(!path.contains(&0), "a member name carries a NUL");
            members += 1;
        }
        // The rest of the tree is still there, so what the refusal cost is the one entry.
        assert!(members > 1, "the archive holds only {members} members");
    }

    #[test]
    fn a_used_slot_past_the_end_marker_is_reported_and_never_handed_back() {
        // Every driver stops at the marker, so an entry past it is storage nothing else on
        // the volume can see. Handing it back would show a caller a file no other tool
        // agrees exists, which is worse than not showing it — so it is reported and skipped.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let root = at(
            &layout,
            layout.root_dir_start_sector().expect("a root region"),
        );

        // The first free slot, which is where the writer put the end marker, gets an entry.
        let mut placed = None;
        for slot in 0..layout.root_entries as usize {
            let off = root + slot * DIR_ENTRY_SIZE;
            if bytes[off] == NAME_END {
                let mut ghost = [0u8; DIR_ENTRY_SIZE];
                ghost[..11].copy_from_slice(b"GHOST   TXT");
                ghost[11] = DirAttributes::ARCHIVE.bits();
                // A slot after the marker rather than at it, so the marker still terminates
                // the directory and this is genuinely past it.
                let past = off + DIR_ENTRY_SIZE;
                bytes[past..past + DIR_ENTRY_SIZE].copy_from_slice(&ghost);
                placed = Some(slot + 1);
                break;
            }
        }
        assert!(placed.is_some(), "the fixture's root has no free slot");

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let root_node = r.root();
        let names: Vec<Vec<u8>> = r
            .read_dir(&root_node)
            .expect("read")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            !names.contains(&b"GHOST.TXT".to_vec()),
            "an entry past the end marker was handed back: {names:?}"
        );
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("follows the end marker")),
            "{:#?}",
            r.scan().anomalies()
        );
        // And a strict read stops at it rather than quietly returning the shorter listing.
        let mut strict = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let root_node = strict.root();
        assert!(matches!(
            strict.read_dir(&root_node),
            Err(ReadError::EntriesAfterEnd { .. })
        ));
    }

    #[test]
    fn a_scan_that_stopped_short_does_not_report_lost_clusters() {
        // The lost-cluster finding is the one that needs the *whole* allocation: a cluster
        // is lost when nothing reached it, and "nothing reached it" is only true once the
        // walk has been everywhere. A scan that stopped at a bound reached fewer clusters
        // than the tree owns, so reporting the rest as unreferenced would turn a partial
        // traversal into a fact about the volume.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        for limits in [
            Limits::new().max_walk_entries(2),
            Limits::new().max_findings(1),
        ] {
            let mut r = Reader::open_with(
                Cursor::new(image.as_bytes()),
                &OpenOptions::new()
                    .policy(ReadPolicy::Lenient)
                    .limits(limits),
            )
            .expect("open");
            let report = r.scan();
            assert!(
                !report
                    .anomalies()
                    .iter()
                    .any(|a| a.detail.contains("reached by no chain")),
                "a scan that stopped short reported lost clusters: {:#?}",
                report.anomalies()
            );
        }
        // And with no bound in the way, the same volume scans clean — so the case above is
        // the bound doing something rather than the fixture having nothing to find.
        let mut r = Reader::open(Cursor::new(image.as_bytes())).expect("open");
        assert!(r.scan().is_clean());
    }

    #[test]
    fn a_scan_that_never_looked_is_not_a_clean_verdict() {
        // A cap of zero stops the scan before it reads a sector. The report is empty, and it
        // is *not* clean: an absence of findings from a scan that never looked is an absence
        // of looking, and a caller acting on `is_clean` must not read it as a verdict. This
        // is the ext reader's rule too, and it is one rule — both scans collect through the
        // same bounded accumulator, which is what records that reaching the cap stopped it.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let mut r = Reader::open_with(
            Cursor::new(image.as_bytes()),
            &OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .limits(Limits::new().max_findings(0)),
        )
        .expect("open");
        let report = r.scan();
        assert!(report.anomalies().is_empty());
        assert!(report.is_truncated());
        assert!(!report.is_clean(), "a truncated report claimed a verdict");
        assert!(report.to_report().to_json().contains("\"clean\":false"));
    }

    #[test]
    fn a_chain_that_loops_is_bounded_rather_than_followed() {
        // Nothing in a table says a chain ends, so a chain that points back at itself would
        // be followed forever. The bound is the volume's own cluster count, which a chain
        // cannot exceed without repeating one.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let start = {
            let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
            let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
            match node.storage {
                Storage::Chain(start) => start,
                _ => panic!("the fixture's multi-cluster file owns no chain"),
            }
        };

        // Point the chain's second cluster back at its first.
        for copy in 0..layout.fats {
            let off = at(&layout, layout.fat_start_sector(copy).expect("a table"))
                + table::entry_offset(FatType::Fat16, start + 1) as usize;
            bytes[off..off + 2].copy_from_slice(&(start as u16).to_le_bytes());
        }

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        assert!(matches!(
            r.chain(start),
            Err(ReadError::ChainTooLong { .. })
        ));
        // A read of the file stops where its chain returns: its length is more than the two
        // clusters the loop holds, so a read that followed the chain to the length would hand
        // the first cluster out a second time as the file's third. A strict read refuses the
        // file there, and a lenient one has nothing to put past it but zeros.
        let past_the_loop = 2 * u64::from(layout.bytes_per_cluster());
        assert!(5000 > past_the_loop);
        let mut window = [0xaa_u8; 16];
        let mut strict = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let file = strict.lookup(b"/a-long-file-name.text").expect("lookup");
        assert!(
            matches!(strict.read_data(&file), Err(ReadError::ChainTooLong { start: from, .. }) if from == start),
            "a read round the loop"
        );
        assert!(matches!(
            strict.read_into(&file, past_the_loop, &mut window),
            Err(ReadError::ChainTooLong { .. })
        ));
        let data = r.read_data(&file).expect("a lenient read");
        let (held, lacked) = data.split_at(past_the_loop as usize);
        assert!(held.iter().all(|&b| b == b'x') && lacked.iter().all(|&b| b == 0));
        assert_eq!(data.len(), 5000);
        assert_eq!(
            r.read_into(&file, past_the_loop, &mut window)
                .expect("a window"),
            window.len()
        );
        assert_eq!(window, [0; 16]);
        assert_eq!(r.passed_deviations().findings().len(), 1);
        // A *directory* whose chain cycles is the other half, and the expensive one. The
        // chain walks above stop at a repeat in two steps; the slot walk a directory read
        // goes through had no such check and re-read the cycling cluster once per cluster
        // the volume owns before refusing — and a scan absorbs that error and carries on, so
        // the cost was paid afresh for every directory in the volume. A 32 MiB volume of
        // such directories runs to hundreds of gigabytes of reads.
        //
        // Both shapes refuse; only the work says which was done, so the reads are counted.
        let mut cycled = bytes.clone();
        let dir_start = {
            let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
            let node = r.lookup(b"/EFI").expect("lookup");
            match node.storage {
                Storage::Chain(start) => start,
                _ => panic!("a FAT16 subdirectory owns a chain"),
            }
        };
        for copy in 0..layout.fats {
            let off = at(&layout, layout.fat_start_sector(copy).expect("a table"))
                + table::entry_offset(FatType::Fat16, dir_start) as usize;
            cycled[off..off + 2].copy_from_slice(&(dir_start as u16).to_le_bytes());
        }

        let (source, reads) = crate::io::Counting::new(cycled.clone());
        let mut counted = Reader::open(source).expect("open");
        let dir = counted.lookup(b"/EFI").expect("lookup");
        let before = reads.borrow().len();
        assert!(
            matches!(counted.read_dir(&dir), Err(ReadError::ChainTooLong { .. })),
            "a directory whose chain cycles is refused"
        );
        let cost = reads.borrow().len() - before;
        assert!(
            cost < 64,
            "a directory cycling on one cluster cost {cost} reads"
        );
        // A lenient read ends the directory where its chain returns and keeps what the
        // clusters before that hold, each read once.
        let mut passed_over = Reader::open_with(
            Cursor::new(cycled.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let dir = passed_over.lookup(b"/EFI").expect("lookup");
        let names: Vec<Vec<u8>> = passed_over
            .read_dir(&dir)
            .expect("a lenient read keeps the entries")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec![b"BOOT".to_vec()]);

        // And the scan says what it is rather than running forever.
        assert!(!r.scan().is_clean());
    }

    #[test]
    fn a_chain_looping_onto_itself_is_told_apart_from_a_cluster_two_chains_share() {
        // Whose claim is repeated decides what the scan says: a cluster this walk already
        // stepped through is the chain looping onto itself, and blaming "another chain"
        // for it would send a reader hunting for a second file that does not exist. The
        // chain's second cluster is pointed back at its first, so the walk returns to
        // where it began.
        let image = image(64, FatTypeRequest::Exactly(FatType::Fat16));
        let layout = *image.layout();
        let mut bytes = image.into_bytes();
        let start = {
            let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
            let node = r.lookup(b"/a-long-file-name.text").expect("lookup");
            match node.storage {
                Storage::Chain(start) => start,
                _ => panic!("the fixture's multi-cluster file owns no chain"),
            }
        };
        for copy in 0..layout.fats {
            let off = at(&layout, layout.fat_start_sector(copy).expect("a table"))
                + table::entry_offset(FatType::Fat16, start + 1) as usize;
            bytes[off..off + 2].copy_from_slice(&(start as u16).to_le_bytes());
        }

        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open");
        let report = r.scan();
        let said = report
            .anomalies()
            .iter()
            .find(|a| a.detail.contains("loops"))
            .unwrap_or_else(|| panic!("no loop finding: {}", report.to_report().to_table()))
            .detail
            .clone();
        assert!(
            said.contains(&format!(
                "the chain from cluster {start} returns to cluster {start}"
            )),
            "{said}"
        );
        assert!(
            said.contains("a-long-file-name.text"),
            "the owning path rides along: {said}"
        );
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("another chain")),
            "a loop is not a cross-link: {}",
            report.to_report().to_table()
        );
    }

    #[test]
    fn the_reader_never_panics_on_mangled_images() {
        // The never-panic contract: opening and every read path return errors on malformed
        // bytes, never crash. A deterministic sweep over degenerate geometry, truncations,
        // and bit-flips of a valid volume; the cargo-fuzz target in fuzz/ is the exhaustive
        // version.
        let image = image(2, FatTypeRequest::Exactly(FatType::Fat12)).into_bytes();

        fn drive(bytes: &[u8]) {
            for options in [
                OpenOptions::new(),
                OpenOptions::new().policy(ReadPolicy::Lenient),
                OpenOptions::new()
                    .policy(ReadPolicy::Lenient)
                    .charset(ShortNameCharset::Cp437),
                OpenOptions::new().base(512).policy(ReadPolicy::Lenient),
                // The first sector of the first table, and a byte of the next.
                OpenOptions::new()
                    .policy(ReadPolicy::Lenient)
                    .bad_ranges(crate::BadRanges::parse(&b"512 513 x"[..]).expect("a list")),
            ] {
                let Ok(mut r) = Reader::open_with(Cursor::new(bytes), &options) else {
                    continue;
                };
                let _ = r.verify_tables();
                let _ = r.info_sector();
                let _ = r.volume_label();
                let _ = r.scan();
                if let Ok(entries) = r.walk() {
                    for e in &entries {
                        let _ = r.read_data(&e.node);
                        if let Storage::Chain(start) = e.node.storage {
                            let _ = r.chain(start);
                        }
                    }
                    for e in &entries {
                        let _ = r.lookup(&e.path);
                    }
                }
                for path in [&b"/"[..], b"/../..", b"/a/b/c", b"//./"] {
                    let _ = r.lookup(path);
                }
            }
        }

        drive(&image);

        // Degenerate geometry that would divide by zero or underflow if unguarded. Offsets
        // are into the parameter block at the start of sector 0.
        for (off, len, fill) in [
            (11usize, 2usize, 0xffu8), // BPB_BytsPerSec
            (13, 1, 0x00),             // BPB_SecPerClus
            (14, 2, 0xff),             // BPB_RsvdSecCnt
            (16, 1, 0xff),             // BPB_NumFATs
            (17, 2, 0xff),             // BPB_RootEntCnt
            (19, 2, 0xff),             // BPB_TotSec16
            (22, 2, 0xff),             // BPB_FATSz16
            (32, 4, 0xff),             // BPB_TotSec32
        ] {
            let mut mangled = image.clone();
            mangled[off..off + len].fill(fill);
            drive(&mangled);
        }

        // Truncations at assorted lengths.
        for len in [0usize, 1, 511, 512, 513, 1024, 4096, 65_536] {
            drive(&image[..len.min(image.len())]);
        }

        // Deterministic single-byte flips across the metadata region, one image reused
        // (flip, drive, restore) so the sweep stays cheap.
        let mut flip = image.clone();
        let span = flip.len().min(96 * 1024);
        let mut i = 0usize;
        while i < span {
            let orig = flip[i];
            flip[i] ^= 0xff;
            drive(&flip);
            flip[i] = orig;
            i += 251; // a prime stride, so flips land on varied field offsets
        }

        // A few fixed non-image patterns.
        drive(&vec![0x00u8; 8192]);
        drive(&vec![0xffu8; 8192]);
        let ramp: Vec<u8> = (0..8192u32).map(|k| (k % 256) as u8).collect();
        drive(&ramp);
    }
}
