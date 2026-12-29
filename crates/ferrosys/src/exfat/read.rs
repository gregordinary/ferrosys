//! The reader: parse an exFAT volume back into a geometry, a directory tree, and file
//! contents.
//!
//! It reads volumes other implementations wrote, not only the ones this crate writes. Both
//! run shapes the format defines are followed through one implementation — a stream that
//! declares `NoFatChain` is read as consecutive clusters and the allocation table is not
//! consulted for it, and a stream that does not is followed through the table — and the two
//! coalesce into one answer, because which of them a file uses is a property of how it was
//! written rather than of what it holds.
//!
//! One shape the format permits is outside what this reads: a volume recording two allocation
//! tables, which is the transaction-safe variant. It is refused by name below the policy
//! threshold, so it is refused under [`ReadPolicy::Lenient`] as well as under `Strict` — see
//! [`ReadError::TexFat`]. Misreading one as an ordinary volume would follow the wrong table on
//! a volume whose whole point is that there are two.
//!
//! # Robustness and strictness
//!
//! Two properties are kept apart. *Robustness* is always on: every on-disk field is
//! bounds-checked and every fallible step returns a [`ReadError`] rather than panicking or
//! reading out of range, on any input — including one built to break it.
//!
//! *Conformance strictness* is a policy: a threshold over the [`Severity`] of the
//! [`Anomaly`] a deviation carries. [`ReadPolicy::Strict`], the default, is fatal at any
//! deviation an exFAT volume this crate writes would not carry, so a strict read either
//! yields the filesystem the image describes or names the deviation that stopped it.
//!
//! **A strict read accepts every volume this crate's own writer produces, and every state a
//! conformant driver can leave behind.** The first half is the line the severities are drawn
//! against, and it is what makes the two halves of the family one thing rather than two: a
//! format followed by a strict open is a round trip at every input the writer accepts. The
//! second half is what keeps that from refusing ordinary images — a volume a driver had open
//! and did not put down, and a stream whose written length trails its allocated length, are
//! both states this crate's writer never produces and every driver produces routinely. Each
//! is reported at [`Severity::Cosmetic`], so a strict read of a card someone pulled out of a
//! reader still succeeds and still says what it found.
//!
//! [`ReadPolicy::Lenient`] moves the threshold above every severity, so nothing is fatal. A
//! whole-volume [`scan`](Reader::scan) checks both boot regions, the allocation table's
//! reserved entries, the three residents of the cluster heap, every directory entry set, and
//! every cluster the tree reaches against the allocation bitmap — including the clusters the
//! bitmap says are in use and nothing reaches — collecting each deviation as an [`Anomaly`]
//! into a [`ScanReport`] instead of stopping at the first.
//!
//! # The volume's own case folding
//!
//! exFAT compares names case-insensitively, and what that means is a mapping the volume
//! carries in its cluster heap rather than a property of Unicode. So the table is read at
//! open, its checksum verified, its run compression decoded, and every lookup and every
//! `NameHash` check goes through it. A reader that folded through its own copy would resolve
//! names a driver does not and miss names a driver finds.
//!
//! # What an exFAT volume does not tell you
//!
//! There is no owner, no permission bits beyond a read-only flag, no symbolic link, no second
//! name for a file, and no extended attribute. Each is filled from the caller's [`Synthesis`]
//! on the extraction surface and named there.
//!
//! The handle opens over any [`Read`] + [`Seek`] source at an arbitrary byte offset, so it
//! reads a volume inside a partitioned disk image as readily as a bare one.

use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::{ControlFlow, Range};
use std::rc::Rc;

use crate::bad_ranges::{BadRange, Listed};
use crate::bytes::{get_u16, get_u32, get_u64};
use crate::clock::WriterClock;
use crate::cluster_set::{ChainPlace, ClusterSet};
use crate::fidelity::Synthesis;
use crate::finding::{Family, Finding, Findings, PassedDeviations, Severity};
use crate::held_names::{AS_STORED, HeldNames, Names};
use crate::io::{Bounded, offset_of, read_exact_at};
use crate::part::TreePart;
use crate::path::{is_hostile_component, is_reserved_name_char, read_alike};
use crate::policy::{Limits, MAX_PATH, ReadPolicy};
use crate::time::{ClockDoubt, Timestamp};
use crate::tree::{Attributes, Bound, Child, FsTree, NodeKind, TreeEntry, TreeError, Usage};

use super::geometry::{ExfatLayout, FIRST_CLUSTER, layout_from_boot};
use super::model::MAX_DIRECTORY_BYTES;
use super::ondisk::{
    AllocationBitmapEntry, BAD_CLUSTER, BITMAP_IDENTIFIER, BOOT_REGION_SECTORS, CHECKSUM_SECTOR,
    DIR_ENTRY_SIZE, EXTENDED_BOOT_FIRST_SECTOR, EXTENDED_BOOT_SECTORS, EXTENDED_BOOT_SIGNATURE,
    EntryType, FAT_ENTRY_MEDIA, FAT_ENTRY_RESERVED, FILE_SYSTEM_MINOR_REVISION, FileAttributes,
    FileEntry, FileNameEntry, MAIN_BOOT_REGION_SECTOR, MANDATORY_UPCASE_UNITS, MAX_LABEL_UNITS,
    MainBootSector, NAME_UNITS_PER_ENTRY, PERCENT_IN_USE_MAX, PERCENT_IN_USE_UNKNOWN, ParseError,
    SECONDARY_ALLOCATION_POSSIBLE, SECONDARY_NO_FAT_CHAIN, StreamExtensionEntry, UpcaseTable,
    UpcaseTableEntry, VOLUME_FLAG_ACTIVE_FAT, VOLUME_FLAG_MEDIA_FAILURE, VOLUME_FLAG_VOLUME_DIRTY,
    VolumeLabelEntry, boot_checksum, checksum_sector_value, entry_set_checksum,
    extended_boot_signature, name_hash, percent_in_use, unpack_timestamp, upcase_checksum,
    utc_offset_minutes,
};

mod deleted;
pub use deleted::Deleted;

/// The most bytes of an up-case table this reader loads.
///
/// A table maps the Basic Multilingual Plane and nothing beyond it, so 65536 units — 131072
/// bytes — is every mapping one could state, and the run-compressed form every implementation
/// writes is a twentieth of that. A declared length past this is not a table length, and
/// loading it would be an allocation an image chose.
const MAX_UPCASE_BYTES: u64 = 2 * 0x1_0000;

/// The bytes one entry of the allocation table is.
const TABLE_ENTRY_SIZE: u64 = 4;

/// The subsystem a deviation was found in.
///
/// exFAT has seven, and they are neither ext's nor FAT's: there is no superblock and no group
/// descriptor, and the two things FAT keeps in one allocation table are two structures here —
/// the table says what chains where and the bitmap says what is in use, and a volume can be
/// wrong about either alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Category {
    /// A boot region — the Main Boot Sector, the sectors behind it, or its checksum.
    BootRegion,
    /// The allocation table, or a chain it records.
    AllocationTable,
    /// The allocation bitmap, or the allocation it records.
    AllocationBitmap,
    /// The up-case table, or the entry describing it.
    UpcaseTable,
    /// A directory, an entry set in it, or a name one carries.
    Directory,
    /// The source the filesystem is read from, rather than the filesystem: a read the
    /// source failed for a reason other than ending. A scan holds these apart from its
    /// findings, as [`source_failures`](crate::ScanReport::source_failures).
    Source,
    /// The cluster heap, the clusters streams and directories are stored in, where a deviation
    /// is one of the heap itself rather than of what a cluster of it holds: the source ending
    /// inside it.
    ClusterHeap,
}

impl Category {
    /// The lowercase name of this subsystem, for a rendered report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::BootRegion => "boot region",
            Category::AllocationTable => "allocation table",
            Category::AllocationBitmap => "allocation bitmap",
            Category::UpcaseTable => "up-case table",
            Category::Directory => "directory",
            Category::ClusterHeap => "cluster heap",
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
    /// Sector number within the volume, when the deviation is sector-addressed. This is what
    /// becomes the byte offset a [`Finding`] carries.
    ///
    /// Sixty-four bits wide, unlike the cluster beside it: an exFAT volume's length is
    /// recorded in sectors as a 64-bit field, so a sector number is the one coordinate here
    /// that a 32-bit value would truncate on a large volume.
    pub sector: Option<u64>,
    /// Cluster number, when the deviation is cluster-addressed.
    pub cluster: Option<u32>,
    /// Index of a directory entry within its directory, counting 32-byte slots from zero.
    pub entry: Option<u32>,
}

impl Location {
    /// This location with any coordinate `other` carries that this one does not.
    ///
    /// A deviation knows where it is in its own terms — a table entry knows its cluster — and
    /// the walk that met it knows the rest. Merging rather than replacing is what keeps the
    /// more specific of the two.
    fn or(self, other: Self) -> Self {
        Self {
            sector: self.sector.or(other.sector),
            cluster: self.cluster.or(other.cluster),
            entry: self.entry.or(other.entry),
        }
    }

    /// A location naming the directory entry at `index`, and nothing else.
    const fn at_entry(index: u32) -> Self {
        Self {
            sector: None,
            cluster: None,
            entry: Some(index),
        }
    }

    /// A location naming `cluster`, and nothing else.
    const fn at_cluster(cluster: u32) -> Self {
        Self {
            sector: None,
            cluster: Some(cluster),
            entry: None,
        }
    }

    /// A location naming `sector`, and nothing else.
    const fn at_sector(sector: u64) -> Self {
        Self {
            sector: Some(sector),
            cluster: None,
            entry: None,
        }
    }
}

/// A typed deviation from what this crate would emit, carrying its severity, the subsystem it
/// was found in, where it sits, and a human description.
///
/// This is exFAT's structured value, and it stays exFAT's: the subsystem is a [`Category`]
/// rather than a word, and the place is a cluster, a sector, and an entry index, because
/// those are what a consumer reasoning about an exFAT volume acts on.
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

    /// The sector size is the addressing unit an exFAT location is stated in.
    fn to_finding(&self, unit: u32) -> Finding {
        Anomaly::to_finding(self, unit)
    }
}

impl Anomaly {
    /// Project this anomaly into the crate's family-agnostic [`Finding`], resolving a
    /// sector-addressed location to the byte offset that sector sits at under
    /// `bytes_per_sector`.
    ///
    /// The coordinates carry exFAT's own words, outermost first — `cluster`, then `sector`,
    /// then `entry` — which is the order a person reads a location in. A cluster number is
    /// not converted to an offset, because where it sits depends on the layout rather than on
    /// the number alone, so an anomaly located only by one carries no offset.
    #[must_use]
    pub fn to_finding(&self, bytes_per_sector: u32) -> Finding {
        // Destructured exhaustively on purpose: a field added to `Anomaly` is a compile error
        // here, which forces a decision about what the projection carries rather than letting
        // a new fact about a finding go silently unreported.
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
            Family::ExFat,
            category.as_str(),
            &[
                ("cluster", cluster.map(u64::from)),
                ("sector", sector),
                ("entry", entry.map(u64::from)),
            ],
            // The sector is what addresses bytes. A cluster number does not: where it sits
            // depends on the layout rather than on the number alone.
            sector,
            bytes_per_sector,
            detail,
        )
    }
}

/// A failure reading an exFAT volume.
///
/// The variants divide into three kinds. A few are the source's rather than the image's
/// ([`Io`](Self::Io)) or a caller's bound being reached ([`FileTooLarge`](Self::FileTooLarge),
/// [`WalkTooLarge`](Self::WalkTooLarge)). Most are deviations from what an exFAT volume this
/// crate writes carries, each of which projects to a typed [`Anomaly`] through
/// [`anomaly`](Self::anomaly) — so the same fault is an error under [`ReadPolicy::Strict`] and
/// a collected finding under a scan, described the same way either time. The rest are a
/// caller asking for something that is not there.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The underlying source could not be read or sought.
    ///
    /// Carried as [`TreeError::Io`] describes, which is where the rule this crate records an
    /// i/o failure by is written out: the kind beside the message, so a caller tells a
    /// truncated image from an environment failure without matching on text.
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
    /// The Main Boot Sector does not describe an exFAT volume: a field holds a value no such
    /// volume carries, or the fields do not agree with each other.
    ///
    /// This is what detection answers "not ours" to. The reader names what is wrong instead,
    /// because a caller who reached the reader has already been told the image is an exFAT
    /// volume and needs to know why it is not readable as one.
    #[error("the boot sector does not describe an exFAT volume: {detail}")]
    #[non_exhaustive]
    BadBootSector {
        /// Which of the sector's fields does not agree with the others.
        detail: String,
    },
    /// The volume records two allocation tables, which is the transaction-safe variant of the
    /// format.
    ///
    /// A second table is not a mirror. It is the other half of a transaction mechanism, and
    /// which of the two is live is `VolumeFlags` bit 0 — so a reader that treated the volume
    /// as an ordinary one would follow whichever table it picked and be right half the time.
    /// Refusing by name is the only answer that does not silently misread it.
    #[error("this volume records two allocation tables, which is the transaction-safe variant")]
    TexFat,
    /// The volume records a count of allocation tables the format does not define: one is a
    /// volume, two the transaction-safe variant, and no other count is either (documented).
    /// The pinned `fsck.exfat` refuses the volume too (observed).
    #[error("a volume with {count} allocation tables is not one the format defines")]
    #[non_exhaustive]
    FatCount {
        /// The count found on disk.
        count: u8,
    },
    /// A boot region's stored checksum is not the checksum of the region's own bytes.
    ///
    /// The checksum covers the region's first eleven sectors, two fields of the first
    /// excepted, so a mismatch means those bytes have changed since a formatter wrote them —
    /// and every geometry field a reader depends on is among them.
    #[error(
        "the boot region at sector {sector} checksums to {computed:#010x} and records \
         {stored:#010x}"
    )]
    #[non_exhaustive]
    BootChecksumMismatch {
        /// The region's first sector: 0 for the main region, 12 for its backup.
        sector: u64,
        /// The checksum the region's bytes make.
        computed: u32,
        /// The value its checksum sector records.
        stored: u32,
    },
    /// A boot region's checksum sector does not hold one value repeated for its whole length.
    ///
    /// The repetition is the format's, and a sector whose words disagree is not a checksum
    /// with a stale tail — it is a sector this reader cannot say the intended value of.
    #[error("the checksum sector of the boot region at sector {sector} does not repeat one value")]
    #[non_exhaustive]
    BootChecksumSectorSplit {
        /// The region's first sector.
        sector: u64,
    },
    /// The backup boot region does not describe the same volume as the main one.
    ///
    /// It exists to be used when the main region cannot be read, so a copy that has drifted is
    /// worse than none: it would restore a geometry the volume does not have. The two fields
    /// outside the region's checksum are not compared — a mounted driver rewrites those in the
    /// main region alone, and a volume in ordinary use has them differing by design.
    #[error(
        "the backup boot region at sector {sector} does not describe the same volume: {detail}"
    )]
    #[non_exhaustive]
    BackupBootRegionDiffers {
        /// Where the backup region begins.
        sector: u64,
        /// Which field differs.
        detail: String,
    },
    /// The volume records a minor revision of the format this reader does not know.
    ///
    /// The format asks an implementation to honour a minor revision above zero rather than
    /// refuse it, so this is a remark: every structure is the one this reader knows, and
    /// something in the volume may mean more than it appears to. A *major* revision other
    /// than 1 is the refusal, and it is [`BadBootSector`](Self::BadBootSector), raised where
    /// the rest of the boot sector is judged.
    #[error(
        "this volume records minor revision {minor} of the format, which this reader does not know"
    )]
    #[non_exhaustive]
    UnknownMinorRevision {
        /// The minor revision found on disk.
        minor: u8,
    },
    /// An extended boot sector does not end with the signature the format requires.
    ///
    /// The region's checksum covers whatever is in the sector, so a region whose eight
    /// signatures are all missing and whose checksum agrees with its bytes is self-consistent
    /// and still not the region the format defines.
    #[error(
        "the extended boot sector at sector {sector} ends with {found:#010x} and the format \
         requires {expected:#010x}"
    )]
    #[non_exhaustive]
    BadExtendedBootSignature {
        /// The sector, counted from the volume's start.
        sector: u64,
        /// The value found in the sector's last four bytes.
        found: u32,
        /// [`EXTENDED_BOOT_SIGNATURE`].
        expected: u32,
    },
    /// A structure names a cluster the volume does not have.
    #[error("cluster {cluster} is not a cluster this volume has")]
    #[non_exhaustive]
    ClusterOutOfRange {
        /// The cluster named.
        cluster: u32,
    },
    /// A stream's first cluster is not one the volume has.
    ///
    /// Clusters number from two, and zero is how an entry says its stream has none.
    #[error("the entry at {index} begins at cluster {cluster}, which this volume does not have")]
    #[non_exhaustive]
    FirstClusterOutOfRange {
        /// The entry set's index within its directory.
        index: u32,
        /// The cluster the stream extension names.
        cluster: u32,
    },
    /// A read reached a sector the volume counts and its source ends before.
    ///
    /// A strict read stops there. A lenient read takes the storage to end at that sector: a
    /// directory holds the entries before it, and a file's bytes from it on are zeros.
    #[error("the source ends before sector {sector}, in {region}")]
    #[non_exhaustive]
    SourceEnds {
        /// The first sector the read needed and the source does not hold.
        sector: u64,
        /// The part of the volume the sector is in.
        region: &'static str,
    },
    /// A chain reaches a cluster the allocation table marks as one the medium could not be
    /// relied on for.
    ///
    /// A bad cluster is not part of any chain: it is a number the format sets aside so that
    /// nothing allocates it. A chain reaching one is a chain into storage a driver was told
    /// to leave alone, which is why it is named rather than followed.
    #[error("the chain reaches cluster {cluster}, which the allocation table marks bad")]
    #[non_exhaustive]
    BadClusterInChain {
        /// The cluster the table marks bad.
        cluster: u32,
    },
    /// A chain's table entry holds a value no chain may contain: free, reserved, or the
    /// bad-cluster mark.
    #[error("the table entry for cluster {cluster} is {entry:#010x}, which no chain may contain")]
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
    /// A stream's allocation ends before the length its entry records.
    ///
    /// A length is a claim about clusters, and one that stops short means the length and the
    /// allocation disagree. A strict read refuses the file, and a lenient one hands back the
    /// length the entry records, with zeros where the allocation holds nothing, and says that
    /// it did.
    #[error("a stream from cluster {start} holds {held} bytes and its entry records {declared}")]
    #[non_exhaustive]
    StreamTooShort {
        /// The stream's first cluster.
        start: u32,
        /// The length the stream extension records.
        declared: u64,
        /// Bytes the allocation actually holds.
        held: u64,
    },
    /// A reserved entry of the allocation table does not hold the value the format defines
    /// for it.
    #[error("table entry {index} is {found:#010x} where the format defines {expected:#010x}")]
    #[non_exhaustive]
    BadReservedEntry {
        /// The entry's index: 0 carries the media descriptor, 1 is reserved.
        index: u32,
        /// The value found.
        found: u32,
        /// The value the format defines.
        expected: u32,
    },
    /// The root directory does not describe one of the residents every volume must carry.
    ///
    /// The allocation bitmap and the up-case table are found by reading the root directory and
    /// nowhere else, so a volume missing one is a volume in which nothing can be allocated or
    /// no name's folding is known. A strict open refuses it. A lenient one reads the tree, which
    /// needs neither: names fold in the 128 characters whose mapping the format fixes, and no
    /// question is asked of the bitmap.
    #[error("the root directory describes no {resident}, which every volume carries")]
    #[non_exhaustive]
    MissingResident {
        /// Which resident, in the format's own words.
        resident: &'static str,
    },
    /// The up-case table's bytes are not the mapping its entry advertises.
    ///
    /// The checksum is the only thing standing between "the table this volume folds through"
    /// and "whatever bytes are at that cluster", so a mismatch means every name comparison on
    /// the volume is being made through a mapping nobody wrote.
    #[error("the up-case table checksums to {computed:#010x} and its entry records {stored:#010x}")]
    #[non_exhaustive]
    UpcaseChecksumMismatch {
        /// The checksum the table's bytes make.
        computed: u32,
        /// The value the describing entry records.
        stored: u32,
    },
    /// The up-case table's entry records a length no mapping of the Basic Multilingual Plane
    /// reaches.
    #[error("an up-case table of {bytes} bytes is longer than the {limit} a mapping can need")]
    #[non_exhaustive]
    UpcaseTooLong {
        /// The length the describing entry records.
        bytes: u64,
        /// The most bytes a mapping of the plane occupies.
        limit: u64,
    },
    /// The allocation bitmap is not one bit per cluster.
    #[error(
        "an allocation bitmap of {bytes} bytes does not hold one bit for each of {clusters} clusters"
    )]
    #[non_exhaustive]
    BitmapWrongSize {
        /// The length the describing entry records.
        bytes: u64,
        /// Clusters the volume has.
        clusters: u32,
    },
    /// A directory entry set's stored checksum is not the checksum of the set's own bytes.
    ///
    /// The checksum covers every entry of the set, which is what makes a half-written one
    /// detectable: a set is a file's whole record, and half of one is not a file.
    #[error(
        "the entry set at entry {index} checksums to {computed:#06x} and records {stored:#06x}"
    )]
    #[non_exhaustive]
    SetChecksumMismatch {
        /// The set's first entry index within its directory.
        index: u32,
        /// The checksum the set's bytes make.
        computed: u16,
        /// The value the file entry records.
        stored: u16,
    },
    /// A file entry's set does not hold the entries it says it does, or is not followed by
    /// them.
    ///
    /// A set is one file entry, one stream extension, and the name entries behind them. A set
    /// that ends early, or one whose secondary entries are not marked as secondary, describes
    /// a file whose record is incomplete.
    #[error("the entry set at entry {index} is not complete: {detail}")]
    #[non_exhaustive]
    IncompleteEntrySet {
        /// The set's first entry index within its directory.
        index: u32,
        /// What is missing from it.
        detail: String,
    },
    /// An entry marked as continuing a set sits where no set is open.
    #[error("entry {index} continues a set that no entry opened")]
    #[non_exhaustive]
    StraySecondaryEntry {
        /// The entry's index within its directory.
        index: u32,
    },
    /// A directory holds an entry of a type this reader does not recognize and the format does
    /// not permit it to ignore.
    ///
    /// The type byte says whether an implementation that does not know an entry may carry on.
    /// A *benign* one it does not know is carried through untouched; a *critical* one means it
    /// cannot claim to understand the volume, which is what this reports.
    #[error("entry {index} is of critical type {entry_type:#04x}, which this reader does not know")]
    #[non_exhaustive]
    UnknownCriticalEntry {
        /// The entry's index within its directory.
        index: u32,
        /// The type byte found there.
        entry_type: u8,
    },
    /// A name's code units are not well-formed UTF-16: it carries a surrogate with no partner,
    /// which stands for no character.
    ///
    /// The name is still read, with each such unit replaced by U+FFFD, so a tree carrying one
    /// is still enumerable under a lenient read.
    #[error("the name at entry {index} is not well-formed UTF-16")]
    #[non_exhaustive]
    IllFormedName {
        /// The set's first entry index within its directory.
        index: u32,
    },
    /// The volume label is not well-formed UTF-16: a surrogate unit in it pairs with nothing.
    ///
    /// The label is handed back with a replacement character where the unit was, as a name
    /// is.
    #[error("the volume label is not well-formed UTF-16")]
    IllFormedLabel,
    /// A name's hash is not the hash of the name behind it.
    ///
    /// The hash is a lookup accelerator: a driver compares it to skip a set without
    /// reassembling the name in it. So a wrong one costs no data and makes the file invisible
    /// to every driver that trusts it — a failure a reader is uniquely placed to name and no
    /// checksum covers, since the set's own checksum is satisfied by a hash and a name that
    /// disagree.
    #[error(
        "the name at entry {index} hashes to {computed:#06x} and its entry records {stored:#06x}"
    )]
    #[non_exhaustive]
    NameHashMismatch {
        /// The set's first entry index within its directory.
        index: u32,
        /// The hash of the up-cased name the set carries.
        computed: u16,
        /// The hash the stream extension records.
        stored: u16,
    },
    /// An entry's name carries a character the format reserves in a name: a control code or
    /// one of `" * / : < > ? \ |` (documented) — the set this crate's writer refuses in a name
    /// and in a label.
    ///
    /// The name is still read and, where the policy allows, handed back as it is stored.
    #[error("the name at entry {index} carries {code:#06x}, a character the format reserves in it")]
    #[non_exhaustive]
    ReservedCharacter {
        /// The entry set's index within its directory.
        index: u32,
        /// The character, as a UTF-16 code point.
        code: u32,
    },
    /// Two entry sets of one directory carry names the volume compares as one: equal once
    /// folded through its own up-case table, which is how every driver compares a name.
    ///
    /// A lookup reaches the first of the two, and the second cannot be reached by its own
    /// name. This crate's writer refuses such a pair.
    #[error(
        "entry {index} carries a name entry {first} carries too, once folded through the \
         volume's up-case table, so a lookup reaches only the first"
    )]
    #[non_exhaustive]
    IndistinguishableNames {
        /// The entry set's index within its directory.
        index: u32,
        /// The index of the earlier set it cannot be told from.
        first: u32,
    },
    /// A directory's written length is short of its length, where the format makes the two one
    /// number for a directory (documented).
    ///
    /// A directory is read to its length, which is its allocation: every slot it holds is an
    /// entry or free, and none is a region nothing was written to. The pinned `fsck.exfat`
    /// accepts the pair and reads the directory to its length (observed), so a scan's default
    /// verdict agrees with it, and a strict read, which holds the volume to the format,
    /// refuses it. A written length past the length is
    /// [`ValidLengthPastEnd`](Self::ValidLengthPastEnd), as it is for a file.
    #[error(
        "the directory at entry {index} records {valid} bytes written of its {declared}, \
         where a directory's two lengths are one"
    )]
    #[non_exhaustive]
    DirectoryValidLength {
        /// The entry set's index within its directory.
        index: u32,
        /// The written length the stream extension records.
        valid: u64,
        /// The length the stream extension records.
        declared: u64,
    },
    /// A chain the allocation table records runs on past the length of the stream it holds.
    ///
    /// The clusters past the length are allocated and hold nothing the stream reads, and
    /// another implementation following the bitmap could hand them out while the chain still
    /// runs through them. Each is claimed by the scan all the same, so one another stream
    /// also claims is named as cross-linked. FAT's reader holds a chain to its length the
    /// same way.
    #[error(
        "the chain from cluster {start} holds {held} bytes of clusters and its stream records \
         {declared}"
    )]
    #[non_exhaustive]
    ChainPastLength {
        /// The chain's first cluster.
        start: u32,
        /// The length the stream records.
        declared: u64,
        /// The bytes the chain's clusters hold.
        held: u64,
    },
    /// A volume GUID entry carries secondary entries, where the format gives it none
    /// (documented).
    ///
    /// They are read as its set all the same, as the generic template for a primary entry
    /// says, so none of them is a stray.
    #[error(
        "the volume GUID entry at entry {index} declares {count} secondary entries, and it has none"
    )]
    #[non_exhaustive]
    VolumeGuidWithSecondaries {
        /// The entry's index within the root directory.
        index: u32,
        /// The secondary count it records.
        count: u8,
    },
    /// An entry's name is one no directory can hold: `.` or `..`, empty, or a name carrying a
    /// path separator or a NUL.
    ///
    /// The first two name a directory rather than something inside it, an empty name names
    /// nothing, a separator would traverse out of the tree, and a NUL would truncate the path
    /// a consumer forms from the name. The field a name arrives in can encode any of them, being
    /// UTF-16 of any content; the format reserves a wider set, which
    /// [`ReservedCharacter`](Self::ReservedCharacter) reports, and these are the ones no
    /// directory can hold whatever its format says, and so the ones never handed back.
    ///
    /// The name itself is not repeated in the message. It is the image's, an image is
    /// untrusted input, and a name built to be one a directory cannot hold is equally free to
    /// carry the control bytes that would rewrite the line it is printed on.
    #[error("the name at entry {index} is one no directory can hold")]
    #[non_exhaustive]
    HostileName {
        /// The set's first entry index within its directory.
        index: u32,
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
    /// A directory entry set names a directory the tree already reaches by another name, or
    /// one of its own ancestors: two sets share the cluster a directory begins at. An exFAT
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
    /// An entry set carries more name entries than its name needs.
    ///
    /// The secondary count is defined as one plus the entries the name occupies, so a set
    /// carrying one the name does not reach into is a set the format does not describe. The
    /// name is still the one `NameLength` states — no implementation reads past it — so this
    /// is a remark about bytes nothing reads rather than a name in doubt.
    #[error("the entry set at entry {index} carries {have} name entries and its name needs {want}")]
    #[non_exhaustive]
    ExcessNameEntries {
        /// Name entries the length the stream extension records occupies.
        want: usize,
        /// Name entries the set carries.
        have: usize,
        /// The set's first entry index within its directory.
        index: u32,
    },
    /// A name's entries hold something other than zero in the unit after its last.
    ///
    /// The stream extension's `NameLength` is where a name ends, and the pinned `fsck.exfat`
    /// holds the entries to the same end: a unit there makes the two disagree, and it calls
    /// the volume corrupted (observed). What lies past a zero unit it passes over, and so does
    /// this. The name is the one `NameLength` states.
    #[error(
        "the name at entry {index} is {length} code units and the unit after them is \
         {unit:#06x} where a name's padding is zero"
    )]
    #[non_exhaustive]
    NameRunsOn {
        /// The set's first entry index within its directory.
        index: u32,
        /// The name's length, as the stream extension records it.
        length: u8,
        /// The unit found after it.
        unit: u16,
    },
    /// A volume label entry sits somewhere other than the root directory, where it is the one
    /// place the format defines for it.
    #[error("a {entry_type} entry sits at entry {index} of a directory that is not the root")]
    #[non_exhaustive]
    MisplacedRootEntry {
        /// The entry's index within its directory.
        index: u32,
        /// What kind of entry it is, in the format's own words.
        entry_type: &'static str,
    },
    /// The root directory carries a second entry of a kind the format defines one of.
    ///
    /// There is one allocation bitmap, one up-case table and one volume label on a volume
    /// outside the transaction-safe variant, which this reader refuses by name anyway. A
    /// reader takes the first of each and steps over the rest, so a second is storage nothing
    /// reads and a second answer to a question with one.
    #[error("a second {entry_type} entry sits at entry {index} of the root directory")]
    #[non_exhaustive]
    DuplicateRootEntry {
        /// The entry's index within the root directory.
        index: u32,
        /// What kind of entry it is, in the format's own words.
        entry_type: &'static str,
    },
    /// The volume label entry records more characters than the field holds.
    ///
    /// `CharacterCount` runs 0 to 11 and the field is eleven code units wide, so a larger
    /// count names units that are not there. Reading the field to its end is the only thing a
    /// reader can do with one, and what lies past the label is the field's zero padding.
    #[error("a volume label of {count} characters is longer than the {limit} the field holds")]
    #[non_exhaustive]
    LabelTooLong {
        /// The count found on disk.
        count: u8,
        /// [`MAX_LABEL_UNITS`].
        limit: usize,
    },
    /// The volume label carries `U+0000`, which is what the field's padding is.
    ///
    /// A label holding one is a label every implementation that reads the field as terminated
    /// rather than counted would read differently, so this crate's writer refuses to produce
    /// one and this answers [`volume_label`](Reader::volume_label) with `None` rather than
    /// handing back a name that is not one.
    #[error("the volume label carries a NUL, which is what the field's padding is")]
    LabelNulUnit,
    /// The volume label carries a character a name may not hold.
    ///
    /// A label reserves the characters a file name does: the control codes and the nine a
    /// path or a pattern gives a meaning to.
    #[error("the volume label carries {ch:?}, which a label may not hold")]
    #[non_exhaustive]
    LabelForbiddenCharacter {
        /// The first such character.
        ch: char,
    },
    /// The allocation bitmap's entry names itself the second bitmap, on a volume with one
    /// allocation table and so one bitmap.
    #[error(
        "the allocation bitmap's entry names itself the second bitmap, and the volume has one \
         allocation table"
    )]
    SecondBitmap,
    /// The allocation bitmap's entry sets flag bits the format reserves.
    #[error("the allocation bitmap's entry sets reserved flag bits {bits:#04x}")]
    #[non_exhaustive]
    BitmapReservedFlags {
        /// The reserved bits that are set.
        bits: u8,
    },
    /// The up-case table maps one of the 128 characters whose mapping the format fixes to
    /// something else.
    ///
    /// A volume may fold every other character its own way. These 128 fold as the format
    /// says — `a` through `z` to `A` through `Z`, and every other one to itself — on every
    /// exFAT volume, which is what makes an ASCII name compare alike everywhere.
    #[error(
        "the up-case table maps U+{character:04X} to U+{maps_to:04X}, and the format fixes that \
         mapping"
    )]
    #[non_exhaustive]
    UpcaseMandatoryMapping {
        /// The character.
        character: u16,
        /// What the table maps it to.
        maps_to: u16,
    },
    /// A directory holds entries after the one that marks its end, which no reader will reach.
    #[error("directory entry {index} follows the end marker and no reader reaches it")]
    #[non_exhaustive]
    EntriesAfterEnd {
        /// The index of the first entry past the marker.
        index: u32,
    },
    /// A directory's entry records no allocation, so it holds not even the byte that ends it.
    #[error("the directory at entry {index} records no clusters, so it holds no entries at all")]
    #[non_exhaustive]
    DirectoryWithoutAllocation {
        /// The set's first entry index within its parent.
        index: u32,
    },
    /// A stream records a length and no first cluster.
    ///
    /// The format states the constraint in both directions: a first cluster of zero means the
    /// stream owns nothing, and the only length a stream owning nothing has is zero. An entry
    /// claiming bytes it has nowhere to keep describes a file whose contents no read can
    /// reach, and the incoherence surfaces halfway through an extraction rather than at the
    /// entry that carries it.
    #[error("the stream at entry {index} records {declared} bytes and no first cluster")]
    #[non_exhaustive]
    StreamWithoutAllocation {
        /// The set's first entry index within its directory.
        index: u32,
        /// The length the stream extension records.
        declared: u64,
    },
    /// A stream records a first cluster and no length.
    ///
    /// The converse of [`StreamWithoutAllocation`](Self::StreamWithoutAllocation), and the
    /// other half of the same constraint: a stream owning nothing has a first cluster of zero,
    /// so a stream naming a cluster and claiming no bytes has an allocation nothing reaches.
    /// The clusters behind it are spent and hold nothing a read can find, which a scan
    /// otherwise meets only at the far end, as clusters in use and reached by no stream.
    #[error("the stream at entry {index} records no bytes and a first cluster of {first_cluster}")]
    #[non_exhaustive]
    AllocationWithoutLength {
        /// The set's first entry index within its directory.
        index: u32,
        /// The cluster the stream extension names.
        first_cluster: u32,
    },
    /// A stream records a length longer than the whole cluster heap.
    ///
    /// exFAT has no holes, so a stream's bytes are its allocation and the heap is what bounds
    /// it. The bound refuses no conformant volume — the whole heap is the most anything in it
    /// could occupy — and without it a 64-bit field turns any volume into an unbounded source
    /// of the zeros an unwritten tail reads as.
    #[error("a stream of {declared} bytes is longer than the {limit} bytes the cluster heap holds")]
    #[non_exhaustive]
    StreamPastHeap {
        /// The length the stream extension records.
        declared: u64,
        /// Bytes the cluster heap holds.
        limit: u64,
    },
    /// The streams a walk has reached record more clusters between them than the heap has.
    ///
    /// exFAT has no holes and a cluster is one stream's, so the lengths a tree's entries
    /// record come to no more than the heap's clusters. A tree recording more names storage
    /// two of its streams share, and a read of every file to its length would hand out more
    /// bytes than the heap holds, an unwritten tail reading as zeros. A strict read stops at
    /// the directory whose entries pass the count.
    #[error(
        "the entries reached record {clusters} clusters of stream between them, and the \
         cluster heap has {limit}"
    )]
    #[non_exhaustive]
    StreamsPastHeap {
        /// The clusters the lengths reached so far come to.
        clusters: u64,
        /// The clusters the heap has.
        limit: u32,
    },
    /// A directory records a length past the cap the format puts on one.
    ///
    /// It is the one capacity limit exFAT puts on a tree's shape, and it is what keeps the
    /// cost of reading a directory a property of the format rather than of the number the
    /// entry happens to carry: every slot the length covers is read, so an unbounded length
    /// is an unbounded read per directory.
    #[error(
        "the directory at entry {index} records {declared} bytes, more than the {limit} the \
         format allows one"
    )]
    #[non_exhaustive]
    DirectoryTooLong {
        /// The set's first entry index within its parent.
        index: u32,
        /// The length the stream extension records.
        declared: u64,
        /// [`MAX_DIRECTORY_BYTES`].
        limit: u64,
    },
    /// A directory's length is not a whole number of clusters.
    ///
    /// The format states a directory's `DataLength` as the entire size of its allocation, and
    /// an allocation is clusters — so every conformant volume's is a multiple of the cluster
    /// size. A directory is enumerated by the clusters its length covers, so a length that is
    /// not one is a number neither honoured nor meaningful.
    #[error(
        "the directory at entry {index} records {declared} bytes, which is not whole clusters \
         of {bytes_per_cluster}"
    )]
    #[non_exhaustive]
    DirectoryLengthNotClusters {
        /// The set's first entry index within its parent.
        index: u32,
        /// The length the stream extension records.
        declared: u64,
        /// The volume's cluster size.
        bytes_per_cluster: u32,
    },
    /// An entry sets attribute bits the format reserves.
    ///
    /// Eleven of the sixteen are reserved and zero on a conformant volume, bit 3 among them —
    /// which is FAT's volume-label attribute, and is reserved here because exFAT gives the
    /// label an entry type of its own.
    #[error(
        "the entry at entry {index} sets attribute bits {bits:#06x}, which the format reserves"
    )]
    #[non_exhaustive]
    ReservedAttributes {
        /// The set's first entry index within its directory.
        index: u32,
        /// The reserved bits that are set.
        bits: u16,
    },
    /// A stream extension does not declare an allocation possible.
    ///
    /// The format requires the flag on every stream extension, whether or not the stream
    /// currently addresses a cluster — so a clear one is a secondary entry saying it can
    /// address nothing, which no stream extension is.
    #[error("the stream at entry {index} does not declare an allocation possible")]
    #[non_exhaustive]
    AllocationNotPossible {
        /// The set's first entry index within its directory.
        index: u32,
    },
    /// A stream extension that addresses no cluster declares its clusters contiguous.
    ///
    /// `NoFatChain` says the allocation table holds no chain for a stream's clusters, which
    /// describes an allocation; a stream with none has nothing for it to describe.
    #[error(
        "the stream at entry {index} addresses no cluster and declares its clusters contiguous"
    )]
    #[non_exhaustive]
    NoFatChainWithoutAllocation {
        /// The set's first entry index within its directory.
        index: u32,
    },
    /// One of an entry's three times holds a value the encoding does not define.
    ///
    /// A month of zero, a day of 31 in February, a twenty-fifth hour, or a hundredths byte
    /// past 199. A read reports the instant the arithmetic reaches, which is what every driver
    /// does; this is the judgment that says the field was never an instant.
    #[error("the {field} at entry {index} holds a value the encoding does not define")]
    #[non_exhaustive]
    MalformedTimestamp {
        /// The set's first entry index within its directory.
        index: u32,
        /// Which of the three times, in the format's own words.
        field: &'static str,
    },
    /// One of an entry's three times is wholly zero.
    ///
    /// The format gives every entry the three fields and defines no date of zero, and a
    /// volume written where no clock ran carries one: the pinned `fsck.exfat` accepts it
    /// (observed). A read hands back the instant the arithmetic reaches, and this remark says
    /// the field was never set. A field holding anything else the calendar lacks is
    /// [`MalformedTimestamp`](Self::MalformedTimestamp).
    #[error("the {field} at entry {index} is zero, which records no time")]
    #[non_exhaustive]
    UnsetTimestamp {
        /// The set's first entry index within its directory.
        index: u32,
        /// Which of the three times, in the format's own words.
        field: &'static str,
    },
    /// A file or a directory records more written bytes than it has bytes.
    ///
    /// The two lengths are a claim about the same allocation, and the written one being the
    /// larger is not a state any sequence of writes reaches. The pinned `fsck.exfat` calls the
    /// volume corrupted for either (observed).
    #[error("a stream records {valid} bytes written of a length of {declared}")]
    #[non_exhaustive]
    ValidLengthPastEnd {
        /// The written length the stream extension records.
        valid: u64,
        /// The length the stream extension records.
        declared: u64,
    },
    /// A file's written length trails its length, so the bytes between them were allocated
    /// and never written.
    ///
    /// This is a state a driver leaves behind and this crate's writer never produces, since a
    /// format writes every byte it allocates. The volume is conformant and the region is
    /// defined: a read yields zeros there, as every driver does, rather than whatever the
    /// medium last held. A directory's two lengths are one number, and a directory recording
    /// them differently is [`DirectoryValidLength`](Self::DirectoryValidLength) instead.
    #[error("a stream of {declared} bytes has {valid} of them written; the rest reads as zeros")]
    #[non_exhaustive]
    ValidLengthTrails {
        /// The written length the stream extension records.
        valid: u64,
        /// The length the stream extension records.
        declared: u64,
    },
    /// A cluster a stream occupies is one the allocation bitmap says is free.
    ///
    /// The bitmap is the volume's record of what is in use, and a stream that occupies a
    /// cluster it calls free is a volume in which the next allocation overwrites a file.
    #[error("cluster {cluster} is occupied and the allocation bitmap says it is free")]
    #[non_exhaustive]
    ClusterNotAllocated {
        /// The cluster.
        cluster: u32,
    },
    /// Clusters are marked in use in the allocation bitmap and no stream reaches them, so the
    /// space is spent and holds nothing a reader can find.
    #[error("{count} clusters are marked in use and reached by nothing, the first at {first}")]
    #[non_exhaustive]
    LostClusters {
        /// How many.
        count: u64,
        /// The lowest-numbered one.
        first: u32,
    },
    /// The volume records more sectors than its source holds from where it begins: an image
    /// cut short, or a volume longer than the region it was opened in.
    ///
    /// It is [`Severity::Structural`]: the sectors past the source's end are sectors the volume
    /// counts on and does not have. A strict open refuses it. A lenient open goes on past it,
    /// as one of the [`passed_deviations`](crate::FsTree::passed_deviations), and reads every
    /// sector the source does hold as it is; a read that reaches past the end meets
    /// [`SourceEnds`](Self::SourceEnds) there. A scan reports it.
    #[error("the volume records {sectors} sectors and its source holds {held}")]
    #[non_exhaustive]
    SourceTooShort {
        /// The sectors the boot sector records, `VolumeLength`.
        sectors: u64,
        /// The whole sectors the source holds from where the volume begins.
        held: u64,
    },
    /// Two streams both occupy one cluster.
    #[error("cluster {cluster} is occupied by more than one stream")]
    #[non_exhaustive]
    CrossLinkedCluster {
        /// The cluster.
        cluster: u32,
    },
    /// `PercentInUse` holds a value the field does not define.
    ///
    /// The field is a percentage, 0 through 100, or `0xFF` for "not known". A value between
    /// the two is not a stale percentage — it is a byte that was never one.
    #[error(
        "the volume records a PercentInUse of {stated}, and the field holds 0 to 100 or 255 \
         for not known"
    )]
    #[non_exhaustive]
    PercentInUseOutOfRange {
        /// The value found on disk.
        stated: u8,
    },
    /// `PercentInUse` does not say how full the volume actually is.
    ///
    /// The field sits outside the boot region's checksum precisely so a driver can keep it
    /// current, so a stale value is a remark about a number nobody is obliged to have updated
    /// rather than a fault in the volume.
    #[error(
        "the volume records that it is {stated}% in use and {in_use} of its {clusters} \
         clusters are, which is {actual}%"
    )]
    #[non_exhaustive]
    PercentInUseStale {
        /// The value the boot sector records.
        stated: u8,
        /// Clusters the allocation bitmap marks in use.
        in_use: u64,
        /// Clusters the volume has.
        clusters: u32,
        /// The percentage those clusters are.
        actual: u8,
    },
    /// The volume was not cleanly put down by the driver that last had it open.
    ///
    /// The format records this, and it is the format working rather than failing: every field
    /// is what a driver is supposed to have written. It is the one condition under which what
    /// the metadata says and what the volume contains are allowed to differ.
    #[error("{}", crate::finding::NOT_CLEANLY_UNMOUNTED)]
    VolumeDirty,
    /// `VolumeFlags` names the second allocation table and bitmap as the active ones, on a
    /// volume that has one of each.
    ///
    /// The format lets the bit be set only where the volume has two (documented). The one table
    /// there is is the one read, and the pinned `fsck.exfat` reads it without remark (observed),
    /// so this is a remark about a bit nothing acts on.
    #[error(
        "the volume flags name the second allocation table as the active one, and the volume has \
         one"
    )]
    ActiveTableAbsent,
    /// The driver that last had the volume open recorded a failure of the underlying medium.
    #[error("{}", crate::finding::MEDIUM_FAILURE)]
    MediaFailure,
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
    /// Nothing in the format bounds how deep a tree nests, and a walk's entry cap counts
    /// *names* rather than the bytes their paths occupy — so a caterpillar tree of directories
    /// each holding one entry naming the next stays under every count while its paths grow by
    /// one component each and cost the walk their sum. A walk hands out every name's whole
    /// path, so it holds each to this bound.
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
const BOOT_REGIONS: &str = "the boot regions";
const TABLE_REGION: &str = "the allocation table";
const HEAP_REGION: &str = "the cluster heap";

impl ReadError {
    /// How this failure classifies as a deviation from what this crate emits.
    ///
    /// Every variant answers, so a scan describes a fault exactly as a strict read would have.
    /// A source that failed a read for a reason other than ending is not the image's, and
    /// files under [`Category::Source`], which a scan holds apart from its findings. A
    /// caller's own bound is not the image's either, and classifies as
    /// [`Severity::Structural`] all the same: from a scan's point of view the volume could not
    /// be followed past that point.
    #[must_use]
    pub fn anomaly(&self) -> Anomaly {
        let (severity, category, location) = match self {
            ReadError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                ..
            } => (
                Severity::Structural,
                Category::BootRegion,
                Location::default(),
            ),
            ReadError::Io { .. } => (Severity::Structural, Category::Source, Location::default()),
            ReadError::BadRange(_) => (
                Severity::Integrity,
                Category::ClusterHeap,
                Location::default(),
            ),
            ReadError::Parse(_) | ReadError::BadBootSector { .. } => (
                Severity::Structural,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            ),
            ReadError::SourceTooShort { .. } => (
                Severity::Structural,
                Category::BootRegion,
                Location::default(),
            ),
            // A volume the format defines and this reader does not follow, and a count the
            // format defines nothing for. Both are structural because nothing past them can be
            // read.
            ReadError::TexFat | ReadError::FatCount { .. } => (
                Severity::Structural,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            ),
            // The region's own bytes disagree with the answer stored beside them, which is
            // self-inconsistency rather than a matter of form.
            ReadError::BootChecksumMismatch { sector, .. }
            | ReadError::BootChecksumSectorSplit { sector } => (
                Severity::Integrity,
                Category::BootRegion,
                Location::at_sector(*sector),
            ),
            ReadError::BackupBootRegionDiffers { sector, .. }
            | ReadError::BadExtendedBootSignature { sector, .. } => (
                Severity::Conformance,
                Category::BootRegion,
                Location::at_sector(*sector),
            ),
            // The structures are the ones this reader knows — a minor revision says so — and
            // something in the volume may mean more than it appears to.
            ReadError::UnknownMinorRevision { .. } => (
                Severity::Conformance,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            ),
            ReadError::ClusterOutOfRange { cluster }
            | ReadError::BadChainEntry { cluster, .. }
            | ReadError::BadClusterInChain { cluster }
            | ReadError::ChainTooLong { start: cluster, .. }
            | ReadError::StreamTooShort { start: cluster, .. } => (
                Severity::Structural,
                Category::AllocationTable,
                Location::at_cluster(*cluster),
            ),
            ReadError::SourceEnds { sector, region } => (
                Severity::Structural,
                match *region {
                    BOOT_REGIONS => Category::BootRegion,
                    TABLE_REGION => Category::AllocationTable,
                    _ => Category::ClusterHeap,
                },
                Location::at_sector(*sector),
            ),
            // No cluster coordinate: the index is a slot of the table, and the heap's
            // clusters begin at two — projecting a table slot through the cluster field
            // would name heap cluster 0 or 1, which no volume has. The message names the
            // slot itself.
            ReadError::BadReservedEntry { .. } => (
                Severity::Conformance,
                Category::AllocationTable,
                Location::default(),
            ),
            // A volume with no bitmap or no up-case table is one nothing can allocate in or
            // look a name up in, whatever else reads back.
            ReadError::MissingResident { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            ReadError::UpcaseChecksumMismatch { .. } => (
                Severity::Integrity,
                Category::UpcaseTable,
                Location::default(),
            ),
            // The table reads and folds; what it folds ASCII to is not what the format says,
            // which is a field outside the range the format states for it.
            ReadError::UpcaseMandatoryMapping { .. } => (
                Severity::Conformance,
                Category::UpcaseTable,
                Location::default(),
            ),
            // The bitmap reads and is the volume's only one; the entry describing it says
            // something the boot sector contradicts, or sets bits nothing defines.
            ReadError::SecondBitmap | ReadError::BitmapReservedFlags { .. } => (
                Severity::Conformance,
                Category::AllocationBitmap,
                Location::default(),
            ),
            ReadError::UpcaseTooLong { .. } => (
                Severity::Structural,
                Category::UpcaseTable,
                Location::default(),
            ),
            ReadError::BitmapWrongSize { .. } => (
                Severity::Structural,
                Category::AllocationBitmap,
                Location::default(),
            ),
            ReadError::SetChecksumMismatch { index, .. }
            | ReadError::NameHashMismatch { index, .. }
            // Two names a lookup cannot tell apart: every set parses, and the directory answers
            // one name with two sets.
            | ReadError::IndistinguishableNames { index, .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::at_entry(*index),
            ),
            // A name no directory can hold is not a matter of form: no driver creates one and
            // this crate's writer refuses one, so an entry carrying it describes a tree that
            // does not exist rather than one written to a different convention.
            ReadError::HostileName { index }
            | ReadError::IncompleteEntrySet { index, .. }
            | ReadError::StraySecondaryEntry { index }
            | ReadError::DirectoryWithoutAllocation { index }
            // A length with no allocation behind it and a length no allocation could hold are
            // the same fault at two scales: an entry describing bytes that are not there.
            | ReadError::StreamWithoutAllocation { index, .. }
            | ReadError::FirstClusterOutOfRange { index, .. }
            | ReadError::DirectoryTooLong { index, .. } => (
                Severity::Structural,
                Category::Directory,
                Location::at_entry(*index),
            ),
            ReadError::UnknownCriticalEntry { index, .. }
            | ReadError::IllFormedName { index }
            | ReadError::MisplacedRootEntry { index, .. }
            | ReadError::DuplicateRootEntry { index, .. }
            | ReadError::ExcessNameEntries { index, .. }
            | ReadError::NameRunsOn { index, .. }
            // The names are what departs from the format, and the sets read whole.
            | ReadError::NamesReadAlike { index, .. }
            | ReadError::EntriesAfterEnd { index }
            // Each is a recovered field outside the range the format states for it. The
            // volume reads back whole and a field in it means nothing.
            | ReadError::DirectoryLengthNotClusters { index, .. }
            | ReadError::ReservedAttributes { index, .. }
            | ReadError::AllocationNotPossible { index }
            | ReadError::NoFatChainWithoutAllocation { index }
            | ReadError::MalformedTimestamp { index, .. }
            | ReadError::ReservedCharacter { index, .. }
            | ReadError::DirectoryValidLength { index, .. }
            | ReadError::VolumeGuidWithSecondaries { index, .. } => (
                Severity::Conformance,
                Category::Directory,
                Location::at_entry(*index),
            ),
            // Clusters a stream holds and does not read: the entry and its allocation disagree,
            // and the pinned `fsck.exfat` truncates the allocation (observed), as `fsck.fat`
            // does a FAT file's. The volume reads back whole, which puts each a severity below
            // a length with nothing behind it, and the call is FAT's for the same shapes.
            ReadError::AllocationWithoutLength { index, .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::at_entry(*index),
            ),
            ReadError::ChainPastLength { start, .. } => (
                Severity::Integrity,
                Category::AllocationTable,
                Location::at_cluster(*start),
            ),
            ReadError::ValidLengthPastEnd { .. } | ReadError::StreamPastHeap { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            // Both are the root directory's label entry, which is found once at open and has
            // no index a later report could carry.
            ReadError::LabelTooLong { .. }
            | ReadError::LabelNulUnit
            | ReadError::IllFormedLabel
            | ReadError::LabelForbiddenCharacter { .. } => (
                Severity::Conformance,
                Category::Directory,
                Location::default(),
            ),
            // A written length behind a declared one is what every driver leaves behind and
            // this crate's writer never produces. The volume is conformant, so the remark
            // says what the region holds and stops no read.
            ReadError::ValidLengthTrails { .. } => {
                (Severity::Cosmetic, Category::Directory, Location::default())
            }
            // A field never set, which the format's own checker reads past: the set is whole
            // and what it says of that time is that none was kept.
            ReadError::UnsetTimestamp { index, .. } => (
                Severity::Cosmetic,
                Category::Directory,
                Location::at_entry(*index),
            ),
            ReadError::ClusterNotAllocated { cluster }
            | ReadError::CrossLinkedCluster { cluster } => (
                Severity::Integrity,
                Category::AllocationBitmap,
                Location::at_cluster(*cluster),
            ),
            // Every set parses, and the lengths they record are more than the heap holds.
            ReadError::StreamsPastHeap { .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::default(),
            ),
            // Two names for one directory: every set parses, and the sets disagree about the
            // tree they make.
            ReadError::RepeatedDirectory { cluster } => (
                Severity::Integrity,
                Category::Directory,
                Location::at_cluster(*cluster),
            ),
            ReadError::LostClusters { first, .. } => (
                Severity::Conformance,
                Category::AllocationBitmap,
                Location::at_cluster(*first),
            ),
            // Both are the format correctly recording a state a driver put it in, so the
            // volume is well-formed and a strict read carries on. A stale fullness is the
            // same shape: the field is outside the region's checksum so a driver may keep it
            // current, and nothing obliges one to. A flag naming a table the volume does not have
            // is a bit nothing acts on.
            ReadError::VolumeDirty
            | ReadError::MediaFailure
            | ReadError::ActiveTableAbsent
            | ReadError::PercentInUseStale { .. } => (
                Severity::Cosmetic,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            ),
            // A value the field cannot hold is a different remark from one that is merely
            // stale: no driver wrote it, whatever it had been doing.
            ReadError::PercentInUseOutOfRange { .. } => (
                Severity::Conformance,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            ),
            ReadError::NotFound { .. }
            | ReadError::NotADirectory { .. }
            | ReadError::FileTooLarge { .. }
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

/// How a read failure classifies in the crate's family-agnostic frame.
impl From<ReadError> for TreeError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Io { kind, message } => TreeError::source(Family::ExFat, kind, message),
            ReadError::FileTooLarge { .. } => {
                TreeError::limit(Family::ExFat, Bound::FileBytes, &err)
            }
            ReadError::PathTooLong { .. } => {
                TreeError::limit(Family::ExFat, Bound::PathBytes, &err)
            }
            ReadError::WalkTooLarge { .. } => TreeError::limit(Family::ExFat, Bound::Entries, &err),
            // A shape the format defines and this reader does not follow, which is what the
            // shared frame calls unsupported rather than malformed. A count of tables the
            // format does not define is malformed, as every other deviation is.
            ReadError::TexFat => TreeError::Unsupported {
                family: Family::ExFat,
                detail: err.to_string(),
            },
            ReadError::BadRange(_) => TreeError::BadRange {
                family: Family::ExFat,
                detail: err.to_string(),
            },
            other => TreeError::Malformed {
                family: Family::ExFat,
                detail: other.to_string(),
            },
        }
    }
}

/// What a whole-volume [`scan`](Reader::scan) found, in exFAT's own taxonomy.
///
/// This is the crate's [`ScanReport`](crate::ScanReport) over exFAT's [`Anomaly`]: an anomaly
/// names the subsystem as a [`Category`] value and its place as a [`Location`] of cluster,
/// sector, and entry. The addressing unit is the volume's sector size, so a sector-addressed
/// anomaly projects to the byte offset that sector sits at.
pub type ScanReport = crate::ScanReport<Anomaly>;

/// Where a node's bytes are, and how to follow them.
///
/// The domain is closed and the type is exhaustive: an exFAT stream is a run of consecutive
/// clusters the allocation table says nothing about, or a chain through that table, or no
/// allocation at all. There is no fourth, and a fifth arriving *should* break a caller that
/// switches on it.
///
/// Which of the first two a stream uses is declared by its own entry rather than discovered,
/// and the declaration is binding: the format defines the table entries of a consecutive run
/// as meaningless, so a reader that consulted them would follow whatever happened to be there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Storage {
    /// The stream owns no cluster: an empty file, whose entry records a first cluster of zero.
    None,
    /// A run of consecutive clusters beginning here, declared by `NoFatChain`. How many is the
    /// stream's length rounded up to whole clusters.
    Contiguous(u32),
    /// A chain through the allocation table beginning at this cluster.
    Chain(u32),
}

impl Storage {
    /// The first cluster, or `None` for a stream with no allocation.
    #[must_use]
    pub const fn first_cluster(self) -> Option<u32> {
        match self {
            Storage::None => None,
            Storage::Contiguous(first) | Storage::Chain(first) => Some(first),
        }
    }
}

/// The three times a directory entry records, and the zone each was recorded in.
///
/// The instants are absolute: exFAT stores a local time beside the offset it is local to, so
/// the offset has already been applied here and two volumes written in two zones compare
/// directly. The offsets are kept beside them because "no offset was recorded" is a fact about
/// the volume: such a time is by the zone of the [`WriterClock`] the reader was opened with,
/// which is UTC where the caller named none, and a caller that cares which times were qualified
/// can ask.
///
/// The root directory has none — the format stores no entry for it — which is why
/// [`Node::times`] is an [`Option`] rather than fields that would have to hold something
/// invented.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Times {
    /// When the entry was created, to ten milliseconds.
    pub create: Timestamp,
    /// When it was last accessed. The format gives this field no hundredths, so it is granular
    /// to two seconds.
    pub access: Timestamp,
    /// When it was last written, to ten milliseconds.
    pub modify: Timestamp,
    /// The offset from UTC recorded beside the creation time, in minutes, or `None` where the
    /// entry recorded none.
    pub create_offset: Option<i32>,
    /// The offset from UTC recorded beside the access time, in minutes, or `None` where the
    /// entry recorded none.
    pub access_offset: Option<i32>,
    /// The offset from UTC recorded beside the modification time, in minutes, or `None` where
    /// the entry recorded none.
    pub modify_offset: Option<i32>,
    /// What is in doubt about [`create`](Self::create), where the clock was changed over it. A
    /// time whose offset is recorded is in no doubt.
    pub create_doubt: Option<ClockDoubt>,
    /// What is in doubt about [`access`](Self::access), as for the creation time.
    pub access_doubt: Option<ClockDoubt>,
    /// What is in doubt about [`modify`](Self::modify), as for the creation time.
    pub modify_doubt: Option<ClockDoubt>,
}

/// A handle to one node: where its bytes are, what it is, how long it is, and when.
///
/// This is what a walk hands back and what every by-node operation takes. There is no number
/// in it, and deliberately: exFAT has no inodes, so there is nothing that distinguishes a file
/// from a second name for it — the format has no second names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Node {
    /// Where the node's bytes are.
    pub storage: Storage,
    /// The attribute word the file entry carries.
    pub attributes: FileAttributes,
    /// How long the stream is, in bytes.
    ///
    /// For the root directory this is the length of the chain the boot sector names, since the
    /// format records no entry for it and so no length: the root is as long as its allocation.
    pub data_length: u64,
    /// How many of those bytes have been written. Equal to
    /// [`data_length`](Self::data_length) on a volume this crate wrote, since a format writes
    /// every byte it allocates.
    pub valid_data_length: u64,
    /// The times the entry records, or `None` for the root directory, which has no entry.
    ///
    /// It is also how the root is told from anything else. Every other node here was built
    /// from a directory entry and carries that entry's times, so "no entry behind it" is a
    /// property the node carries rather than one recomputed from where its bytes are — and a
    /// subdirectory whose stream extension names the root's own first cluster is still a
    /// subdirectory.
    pub times: Option<Times>,
    /// Where the entries it was read from are, or `None` for the root directory: what says
    /// whether a read of the node rests on bytes the reader was told are bad.
    entry_at: Option<EntryPlace>,
}

/// Where the two entries a node is built from are, each as how far into the volume it is: the file
/// entry, which holds its attributes and times, and the stream extension, which holds its lengths
/// and first cluster. The second follows the first except where a cluster ends between them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct EntryPlace {
    file: u64,
    stream: u64,
}

impl Node {
    /// Whether the node is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.attributes.contains(FileAttributes::DIRECTORY)
    }
}

/// One resolved directory entry: the name it is found under, and a handle to what it points
/// at.
///
/// There is one name and no second: exFAT stores the name whole, in UTF-16, with no shortened
/// legacy form beside it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Entry {
    /// The name the entry is found under, as UTF-8.
    ///
    /// Always a name a directory can hold. An entry whose name is `.` or `..`, is empty, or
    /// carries a path separator or a NUL, is [`HostileName`](ReadError::HostileName) rather
    /// than an [`Entry`], so a path built by joining this onto its directory's stays inside the
    /// tree.
    pub name: Vec<u8>,
    /// A handle to what the entry points at.
    pub node: Node,
    /// Whether the name's units are not well-formed UTF-16, so the text above holds a
    /// replacement character where a unit paired with nothing. Two such names alike as text
    /// are not known to be one name.
    ill_formed: bool,
}

/// One name a [`walk`](Reader::walk) reached: its path, and a handle to what is there.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalkEntry {
    /// Absolute path from the volume root, `/`-joined, always beginning with `/`.
    pub path: Vec<u8>,
    /// A handle to what is at the path.
    pub node: Node,
}

/// How a volume is opened: where it begins, how strictly it is read, what one read may
/// allocate, and which clock its times are by.
///
/// Every input to [`Reader::open_with`] is a field here rather than a parameter, so a knob
/// the reader grows arrives as a field a caller may ignore.
///
/// ```
/// # use ferrosys::exfat::OpenOptions;
/// # use ferrosys::ReadPolicy;
/// // A volume inside a partition, read leniently so a scan can describe what is wrong with
/// // it rather than the open refusing it.
/// let options = OpenOptions::new().base(1 << 20).policy(ReadPolicy::Lenient);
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
    /// reaches every family at once. The builders below set through it, so a caller writes
    /// `OpenOptions::new().base(..)` either way.
    pub common: crate::OpenOptions,
    /// The clock that wrote the volume's times. Defaults to one set to UTC, and right.
    ///
    /// Its zone is for a time the volume records no offset beside. A time that has one keeps it,
    /// and is corrected by how far the clock was out alone.
    pub clock: WriterClock,
}

impl OpenOptions {
    /// Open at the start of the source, strictly, with the default limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: crate::OpenOptions::new(),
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

    /// Read the volume's times as ones that `clock` wrote.
    #[must_use]
    pub const fn clock(mut self, clock: WriterClock) -> Self {
        self.clock = clock;
        self
    }
}

/// A read-only handle over an exFAT volume on any [`Read`] + [`Seek`] source.
///
/// The volume may sit at an arbitrary byte offset within the source — a partition inside a
/// whole-disk image — fixed at open time. Reads seek relative to that offset and return owned
/// buffers, so nothing is borrowed from the source between calls.
///
/// [`OpenOptions`] is how it is opened.
pub struct Reader<R> {
    /// The part of the tree a walk through the shared surface is held to, where one was named.
    part: Option<TreePart>,
    /// The names of the directories [`FsTree::child`] last looked in.
    held_names: HeldNames<Node>,
    /// The source, ending where the caller's region does.
    src: Bounded<R>,
    base: u64,
    /// The Main Boot Sector as it was parsed.
    ///
    /// Boxed because 390 of its 512 bytes are boot code a reader never looks at, and the
    /// reader itself is a variant of the enum the crate's own `open` hands back — where an
    /// outsized variant is a cost every caller of every family pays.
    boot: Box<MainBootSector>,
    layout: ExfatLayout,
    policy: ReadPolicy,
    limits: Limits,
    clock: WriterClock,
    /// The volume's own case folding, decoded from the table its root directory names.
    ///
    /// Read at open because every name comparison goes through it, and folding through
    /// anything else would resolve names a driver does not and miss names a driver finds.
    upcase: UpcaseTable,
    /// Where the allocation bitmap is, as the root directory's describing entry gives it.
    bitmap: Resident,
    /// The name in the root directory's volume label entry, or `None` where the volume carries
    /// none — which the format records as an entry with a character count of zero.
    label: Option<Vec<u8>>,
    /// How long the root directory's chain is, in bytes. The format records no entry for the
    /// root and so no length, so it is measured once at open rather than at every walk.
    root_bytes: u64,
    /// The deviations found while opening, kept so a scan reports them without re-deriving the
    /// geometry and a lenient caller can see them without one.
    ///
    /// Bounded by [`Limits::max_findings`], as a scan's report is, with reaching the bound
    /// recorded: a root directory is the volume's to fill, and how many deviations it holds is
    /// its claim rather than this reader's budget.
    open_anomalies: Findings<Anomaly>,
    /// A one-sector window on the allocation table.
    ///
    /// Following a chain reads one entry at a time and the entries of a chain are usually near
    /// each other, so a window turns a walk of a large file from one seek per cluster into one
    /// per sector. One sector rather than FAT's two, because an entry here is four bytes at a
    /// four-byte-aligned offset and cannot straddle a boundary. The image is read-only, so a
    /// cached window can never go stale.
    fat_window: Option<(u64, Vec<u8>)>,
    /// A one-sector window on the allocation bitmap, for the same reason.
    bitmap_window: Option<(u64, Vec<u8>)>,
    /// Where the allocation bitmap's clusters are, once a question has been asked of it.
    bitmap_chain: Option<BitmapChain>,
    /// Where a chain walk left off: the chain's first cluster, the index within it, and the
    /// cluster at that index.
    ///
    /// A read at an offset has to skip to the cluster holding it, and skipping from the start
    /// every time makes a sequential read of one file quadratic in its length.
    chain_place: ChainPlace,
    /// The listed bytes the up-case table was read from, its chain's among them.
    upcase_listed: Vec<BadRange>,
    /// What the listed bytes leave in doubt of the allocation bitmap, once that has been asked.
    bitmap_doubts: Option<Vec<BitmapDoubt>>,
    /// The clusters the walk in progress has read as directory storage, or `None` between
    /// walks.
    ///
    /// A walk descends into a directory once by its first cluster, and nothing in an entry
    /// stops two directories' storage from meeting further along. Reading each directory
    /// cluster once is what holds a walk's reads to the clusters the heap has, where reading
    /// each directory's storage whole would cost the directories times the clusters they
    /// share.
    walk_dirs: Option<ClusterSet>,
    /// The clusters the lengths of the streams the walk in progress has reached come to.
    walk_clusters: u64,
    /// The whole sectors the source holds from where the volume begins, which a read past is
    /// answered by rather than tried.
    held_sectors: u64,
    /// The fault in the root directory's chain that ends it, where there is one. The open met
    /// it and said so.
    root_chain_fault: Option<Box<ReadError>>,
    /// What ended the open's read of the root directory before the end of what its chain
    /// holds, which is the source ending inside it. Said at the open as well.
    root_read_fault: Option<Box<ReadError>>,
    /// Whether the up-case table was read. Where it was not, how the volume folds a character
    /// past the 128 the format fixes is not known, and neither is the hash of a name holding
    /// one.
    upcase_read: bool,
    /// The deviations the reads of this reader met and went on past.
    passed: PassedDeviations,
    /// The bytes of the source that are not the medium's own, by the caller's list.
    listed: Listed,
    /// The file whose contents a lenient read last went past a fault in, and the first fault
    /// that read met in it. A file is read a window at a time and each window past the fault
    /// meets it again, so each is passed as that first fault: the account holds one per file
    /// and counts every window that met it.
    ///
    /// Boxed as the boot sector is, since a sound volume never fills it.
    faulted_file: Option<Box<(Node, ReadError)>>,
}

/// The clusters of the allocation bitmap, as its chain gives them.
///
/// Resolved whole the first time the bitmap is asked anything. A scan asks of every cluster
/// the tree holds, in whatever order the tree holds them, so a question costs finding a run
/// rather than following the chain to it. A bitmap a formatter lays down is one run, and the
/// most an image can make of one is a run per cluster: a million clusters at the format's
/// largest count and smallest cluster.
struct BitmapChain {
    /// Each run of consecutive clusters: the index within the bitmap its first one is at, and
    /// that cluster.
    runs: Vec<(u64, u32)>,
    /// How many clusters the runs hold between them.
    held: u64,
    /// What ended the chain before the clusters the bitmap's length takes, where it did.
    fault: Option<ReadError>,
}

/// A part of the allocation bitmap that listed bytes leave in doubt.
struct BitmapDoubt {
    /// The bytes of the bitmap: those that were read from the listed ones, or all that is past a
    /// link of its chain.
    bytes: Range<u64>,
    /// The furthest any doubt as far as this one goes, the doubts being in the order they begin.
    until: u64,
    /// The listed bytes.
    met: BadRange,
    /// Whether they are a link of the chain, and not the bytes in doubt themselves.
    is_link: bool,
}

impl BitmapDoubt {
    /// The listed bytes that leave the bytes `asked`, some of which are in this doubt, in it.
    fn within(&self, asked: &Range<u64>) -> BadRange {
        if self.is_link {
            return self.met.clone();
        }
        let (from, to) = (
            asked.start.max(self.bytes.start),
            asked.end.min(self.bytes.end),
        );
        BadRange {
            offset: self.met.offset + (from - self.bytes.start),
            length: to - from,
            ..self.met.clone()
        }
    }
}

/// One of the cluster heap's format-time residents, as the root directory describes it.
///
/// Both of the two a reader must find — the allocation bitmap and the up-case table — are
/// described by a primary entry carrying a first cluster and a length, and neither has a flags
/// field to declare a consecutive run with, so both are chains through the allocation table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Resident {
    first_cluster: u32,
    bytes: u64,
}

/// What a directory parse does with a deviation it meets.
///
/// One parser serves both dispositions, which is what makes a scan describe a fault exactly as
/// the read that stops at it would have.
enum OnDeviation<'a> {
    /// An ordinary read: fatal under the policy, and otherwise gone past and kept.
    Policy {
        policy: ReadPolicy,
        passed: &'a mut PassedDeviations,
        /// The volume's sector size, which a location is addressed in.
        unit: u32,
    },
    /// A scan: every deviation collected, none fatal, and every allocation an entry this
    /// reader does not interpret describes gathered for the scan to claim.
    Collect {
        findings: &'a mut Findings<Anomaly>,
        allocations: &'a mut Vec<BenignAllocation>,
        /// What ended the directory's storage where the scan claimed it, and so what the scan
        /// has named already.
        claim: Claim,
    },
}

/// What claiming a stream's clusters, one by one, came to.
enum Claim {
    /// Every cluster of the stream's length was claimed.
    Whole,
    /// The claim stopped at a fault the scan reported there, which is this one where the fault
    /// was the storage's to give.
    Ended(Option<ReadError>),
}

/// The deviations an open meets, each held to the policy as it is met.
///
/// What the policy refuses is kept apart from what a report will carry, so how many deviations
/// a caller has room for decides how many it is told of and not whether the volume opens.
struct Deviations {
    policy: ReadPolicy,
    /// The first deviation the policy makes fatal.
    refused: Option<ReadError>,
    /// The others, bounded as a scan's report is: what an open holds of them is the caller's
    /// limit and not the volume's to choose.
    kept: Findings<Anomaly>,
    /// The ones among them a strict open stops at, as the reader answers for what it went past.
    passed: PassedDeviations,
    /// The volume's sector size, which a location is addressed in.
    unit: u32,
}

impl Deviations {
    /// Record `err` as a deviation the open met.
    fn push(&mut self, err: ReadError) {
        let anomaly = err.anomaly();
        if self.policy.is_fatal(anomaly.severity) {
            self.refused.get_or_insert(err);
        } else {
            self.passed.note(anomaly.to_finding(self.unit));
            self.kept.push(anomaly);
        }
    }

    /// Hold something the open rests on to the listed ranges. What a strict read refuses there the
    /// open refuses, and what it goes on past is no deviation of the volume's, so a scan is not
    /// told of it.
    fn listed(&mut self, hold: impl FnOnce(&mut OnDeviation<'_>) -> Result<(), ReadError>) {
        let held = hold(&mut OnDeviation::Policy {
            policy: self.policy,
            passed: &mut self.passed,
            unit: self.unit,
        });
        if let Err(err) = held {
            self.refused.get_or_insert(err);
        }
    }
}

/// The allocation a benign entry describes: a primary or secondary entry this reader does not
/// interpret, carrying `AllocationPossible` in the generic template's flags (documented). A
/// scan claims its clusters as it claims a stream's, so they are neither lost nor free to
/// another stream.
struct BenignAllocation {
    /// The index, within its directory, of the set the entry belongs to.
    index: u32,
    /// Where its clusters are.
    storage: Storage,
    /// The length it records.
    bytes: u64,
}

impl OnDeviation<'_> {
    /// Record `err`, having happened at `at`. Returns it as an error where the policy in force
    /// makes it fatal.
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

    /// Answer for the record in `met`, listed bytes, being read from them: `what` in words, of
    /// `category` and at `location`.
    fn listed_record(
        &mut self,
        what: &'static str,
        met: &[BadRange],
        category: Category,
        location: Location,
    ) -> Result<(), ReadError> {
        let OnDeviation::Policy {
            policy,
            passed,
            unit,
        } = self
        else {
            return Ok(());
        };
        let described = |err: &ReadError| Anomaly {
            category,
            location,
            ..err.anomaly()
        };
        passed.hold_listed(*policy, what, met, described, *unit)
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

    /// Answer for `fault`, which ended a directory's storage after the clusters already read.
    ///
    /// A read holds it to the policy as it holds any deviation. A scan claims every stream
    /// cluster by cluster before it reads a directory and names what ends one there, so the
    /// same fault met again by the read of the directory is not a second finding. A fault the
    /// claim did not meet is: claiming a cluster does not read it, so the source ending before
    /// one is met by the read alone.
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

    /// Hand the scan an allocation a benign entry describes. An ordinary read claims nothing.
    fn claim(&mut self, allocation: BenignAllocation) {
        if let OnDeviation::Collect { allocations, .. } = self {
            allocations.push(allocation);
        }
    }
}

/// `anomaly` with its detail led by `path`, where there is one: what a finding about a
/// stream's clusters names the stream by.
fn named(mut anomaly: Anomaly, path: &[u8]) -> Anomaly {
    if !path.is_empty() {
        anomaly.detail = format!("{}: {}", crate::escape::printable(path), anomaly.detail);
    }
    anomaly
}

/// The allocation one entry in the generic template describes, where its flags say it may
/// address clusters: `AllocationPossible` and `NoFatChain` are bits 0 and 1 of a 16-bit field at
/// byte 4 of a primary entry and of an 8-bit one at byte 1 of a secondary, and both keep
/// `FirstCluster` at byte 20 and `DataLength` at byte 24 (documented).
fn generic_allocation(slot: &[u8], primary: bool) -> Option<(Storage, u64)> {
    let flags = if primary {
        get_u16(slot, 4).to_le_bytes()[0]
    } else {
        *slot.get(1)?
    };
    if flags & SECONDARY_ALLOCATION_POSSIBLE == 0 {
        return None;
    }
    let first = get_u32(slot, 20);
    let bytes = get_u64(slot, 24);
    if first == 0 || bytes == 0 {
        return None;
    }
    let storage = if flags & SECONDARY_NO_FAT_CHAIN != 0 {
        Storage::Contiguous(first)
    } else {
        Storage::Chain(first)
    };
    Some((storage, bytes))
}

/// One 32-byte slot of a directory, as it sits on disk.
///
/// The bytes are handed over raw rather than parsed, because a set's checksum is taken over
/// exactly these and a parsed entry has already lost the reserved runs the answer covers.
struct Slot {
    bytes: [u8; DIR_ENTRY_SIZE],
    /// Which slot of the directory this is, counting from zero.
    index: u32,
    /// The cluster it sits in.
    cluster: u32,
    /// The sector it sits in, counted from the volume's start.
    sector: u64,
    /// How far into the volume it is, in bytes.
    at: u64,
    /// Whether it begins with an end mark that is in listed bytes, which ends nothing.
    mark_lost: bool,
}

/// What a read of a directory's storage hands on.
type Step = crate::walk::Step<Slot, Location>;

/// Something the listing of a directory rests on, which was read from listed bytes.
type Rests = crate::walk::Rests<Location>;

impl Slot {
    /// The entry's type byte.
    const fn entry_type(&self) -> EntryType {
        EntryType(self.bytes[0])
    }

    /// Where this slot is, in the coordinates a deviation carries.
    const fn location(&self) -> Location {
        Location {
            sector: Some(self.sector),
            cluster: Some(self.cluster),
            entry: Some(self.index),
        }
    }
}

impl<R: Read + Seek> Reader<R> {
    /// Open the exFAT volume at the start of `src` under the default options.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadBootSector`] when the boot sector does not describe an exFAT volume,
    /// [`ReadError::TexFat`] for the transaction-safe variant, [`ReadError::Io`] when the
    /// source cannot be read, and — under [`ReadPolicy::Strict`] — whichever deviation the
    /// boot regions or the root directory's residents carry, and
    /// [`ReadError::SourceTooShort`] where the source ends before the volume does.
    pub fn open(src: R) -> Result<Self, ReadError> {
        Self::open_with(src, &OpenOptions::new())
    }

    /// Open the exFAT volume `src` holds, under `options`.
    ///
    /// The boot sector is held to everything detection claims a volume by — its signature, its
    /// revision, and its two sizes — so a volume detection does not claim is one this refuses,
    /// and what the reader adds is a reason. A volume it claims is one this opens leniently,
    /// but for three. A volume whose regions do not fit together, or do not fit the volume, has
    /// nowhere to read a tree from, and is [`ReadError::BadBootSector`]. One recording two
    /// allocation tables is [`ReadError::TexFat`], a variant this does not read, and one
    /// recording neither one nor two is [`ReadError::FatCount`], a volume the format does not
    /// define.
    ///
    /// Opening reads more than the boot sector, and it has to: the allocation bitmap and the
    /// up-case table are found by reading the root directory and nowhere else, and a name
    /// cannot be compared or hashed until the table a volume folds through is in hand.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        let mut src = Bounded::new(src, options.common.base, options.common.len);
        let end = src.seek(SeekFrom::End(0))?;
        let available = end.saturating_sub(options.common.base);
        let sector = read_exact_at(&mut src, options.common.base, MainBootSector::SIZE)?;
        let boot = MainBootSector::read_from(&sector)?;
        let layout = layout_from_boot(&boot).map_err(|d| ReadError::BadBootSector {
            detail: d.to_string(),
        })?;

        // Refused before anything else is read, and below the policy threshold: which of a
        // TexFAT volume's two tables is live is a flag rather than a convention, so there is no
        // lenient reading of one — only a coin toss dressed as an answer.
        match boot.number_of_fats {
            1 => {}
            2 => return Err(ReadError::TexFat),
            count => return Err(ReadError::FatCount { count }),
        }

        let mut reader = Self {
            part: None,
            held_names: HeldNames::new(),
            src,
            base: options.common.base,
            boot: Box::new(boot),
            layout,
            policy: options.common.policy,
            limits: options.common.limits,
            clock: options.clock,
            // Replaced below by the volume's own, once the root directory has been read and
            // where it describes one that reads.
            upcase: UpcaseTable::mandatory(),
            bitmap: Resident {
                first_cluster: FIRST_CLUSTER,
                bytes: 0,
            },
            label: None,
            root_bytes: 0,
            open_anomalies: Findings::new(options.common.limits.max_findings),
            fat_window: None,
            bitmap_window: None,
            bitmap_chain: None,
            chain_place: ChainPlace::default(),
            upcase_listed: Vec::new(),
            bitmap_doubts: None,
            walk_dirs: None,
            walk_clusters: 0,
            held_sectors: available / u64::from(layout.bytes_per_sector),
            root_chain_fault: None,
            root_read_fault: None,
            upcase_read: false,
            passed: PassedDeviations::new(),
            listed: Listed::of(&options.common),
            faulted_file: None,
        };

        let mut deviations = Deviations {
            policy: options.common.policy,
            refused: None,
            kept: Findings::new(options.common.limits.max_findings),
            passed: PassedDeviations::new(),
            unit: layout.bytes_per_sector,
        };
        let met: Vec<BadRange> = reader
            .listed
            .within(0, MainBootSector::SIZE as u64)
            .collect();
        deviations.listed(|held| {
            held.listed_record(
                "the boot sector",
                &met,
                Category::BootRegion,
                Location::at_sector(MAIN_BOOT_REGION_SECTOR),
            )
        });
        match reader.check_boot_regions(&mut deviations) {
            // The regions past the source's end say nothing of the volume, and the main boot
            // sector, which is what everything after this is read by, is in hand.
            Err(short @ ReadError::SourceEnds { .. }) => deviations.push(short),
            checked => checked?,
        }
        reader.check_revision(&mut deviations);
        reader.check_volume_state(&mut deviations);
        let (root_bytes, fault) = reader.measure_root()?;
        reader.root_bytes = root_bytes;
        if let Some(fault) = fault {
            deviations.push(fault.clone());
            reader.root_chain_fault = Some(Box::new(fault));
        }
        reader.load_residents(&mut deviations)?;
        // A source ending before the length the sector records, which is where the volume's
        // layout ends and so the last thing an open holds it to.
        if reader.held_sectors < layout.volume_length {
            deviations.push(ReadError::SourceTooShort {
                sectors: layout.volume_length,
                held: reader.held_sectors,
            });
        }

        // The policy's verdict is drawn once, after everything an open reads has been read, so a
        // strict open reports the first deviation in the order the volume is laid out rather
        // than in the order this happens to check.
        if let Some(err) = deviations.refused {
            return Err(err);
        }
        reader.open_anomalies = deviations.kept;
        reader.passed = deviations.passed;
        Ok(reader)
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
        self.passed = passed;
        out
    }

    /// The volume's geometry, as its boot sector describes it and its root directory completes
    /// it.
    ///
    /// This is the same type the planner produces, recovered rather than computed — so a
    /// layout planned and a layout read back from the image it produced compare equal, which
    /// is what makes a format-then-read a round trip rather than two descriptions that happen
    /// to agree. The four fields no boot sector records — where the allocation bitmap and the
    /// up-case table are, and how long each is — are what the root directory said rather than
    /// what a conformant volume would have.
    #[must_use]
    pub const fn layout(&self) -> &ExfatLayout {
        &self.layout
    }

    /// The Main Boot Sector exactly as it was parsed.
    #[must_use]
    pub fn boot_sector(&self) -> &MainBootSector {
        &self.boot
    }

    /// The strictness this reader was opened under.
    #[must_use]
    pub const fn policy(&self) -> ReadPolicy {
        self.policy
    }

    /// The case folding this volume compares and hashes names through, decoded from the table
    /// its root directory names.
    #[must_use]
    pub const fn upcase(&self) -> &UpcaseTable {
        &self.upcase
    }

    /// The volume label, or `None` for a volume that carries none.
    ///
    /// The authority is the root directory's `0x83` entry, which is what a driver and
    /// `exfatlabel` both read and what a rename updates. A volume with no name carries that
    /// entry with a character count of zero rather than no entry at all, and this answers
    /// `None` for it.
    #[must_use]
    pub fn volume_label(&self) -> Option<&[u8]> {
        self.label.as_deref()
    }

    /// Whether a driver had this volume open and did not put it down.
    ///
    /// The volume is well-formed either way — the bit is the format recording a state, not a
    /// departure from it — and it is the one condition under which what the metadata says and
    /// what the volume contains are allowed to differ.
    #[must_use]
    pub const fn volume_dirty(&self) -> bool {
        self.boot.volume_flags & VOLUME_FLAG_VOLUME_DIRTY != 0
    }

    /// Whether a driver recorded a failure of the medium this volume is on.
    #[must_use]
    pub const fn media_failure(&self) -> bool {
        self.boot.volume_flags & VOLUME_FLAG_MEDIA_FAILURE != 0
    }

    /// The root directory.
    ///
    /// Its storage is the chain the boot sector names, and it carries no times, because the
    /// format records no entry for it. Its length is its chain's, measured when the volume was
    /// opened.
    #[must_use]
    pub const fn root(&self) -> Node {
        Node {
            storage: Storage::Chain(self.layout.first_cluster_of_root),
            attributes: FileAttributes::DIRECTORY,
            data_length: self.root_bytes,
            valid_data_length: self.root_bytes,
            times: None,
            entry_at: None,
        }
    }

    // -- opening ------------------------------------------------------------------------

    /// Verify both boot regions: each against its own checksum, and the backup against the
    /// main one.
    ///
    /// The main region is preferred whatever the backup says. A reader that fell back to the
    /// backup would open a volume under a geometry no driver uses, and every driver reads
    /// sector 0.
    fn check_boot_regions(&mut self, out: &mut Deviations) -> Result<(), ReadError> {
        for region in [MAIN_BOOT_REGION_SECTOR, BOOT_REGION_SECTORS] {
            // The eleven sectors the checksum covers, then the sector holding it.
            let covered = self.read_sectors(region, CHECKSUM_SECTOR)?;
            let stored_sector = self.read_sectors(region + CHECKSUM_SECTOR, 1)?;
            let Some(stored) = checksum_sector_value(&stored_sector) else {
                out.push(ReadError::BootChecksumSectorSplit { sector: region });
                continue;
            };
            let computed = boot_checksum(&covered);
            if computed != stored {
                out.push(ReadError::BootChecksumMismatch {
                    sector: region,
                    computed,
                    stored,
                });
            }
            self.check_extended_boot_sectors(region, &covered, out);
        }

        let backup = self.read_sectors(BOOT_REGION_SECTORS, 1)?;
        match MainBootSector::read_from(&backup) {
            Ok(copy) => {
                if let Some(detail) = self.backup_differs(&copy) {
                    out.push(ReadError::BackupBootRegionDiffers {
                        sector: BOOT_REGION_SECTORS,
                        detail,
                    });
                }
            }
            Err(e) => out.push(ReadError::BackupBootRegionDiffers {
                sector: BOOT_REGION_SECTORS,
                detail: e.to_string(),
            }),
        }
        Ok(())
    }

    /// Check the eight extended boot sectors of the region beginning at `region`, whose bytes
    /// are already in `covered`.
    ///
    /// Each ends with [`EXTENDED_BOOT_SIGNATURE`] in its last four bytes, at the end of the
    /// sector rather than at a fixed offset — so where to look is a function of the sector
    /// size. The region's checksum covers whatever is there and says nothing about what it
    /// should be, which is what leaves a region with all eight signatures missing
    /// self-consistent and still not the region the format defines.
    ///
    /// One report per region rather than one per sector: eight sectors that were zeroed
    /// together are one fact about the region, and a scan that spent eight findings on it
    /// would have that much less room for the rest of the volume.
    fn check_extended_boot_sectors(&self, region: u64, covered: &[u8], out: &mut Deviations) {
        let bytes_per_sector = self.layout.bytes_per_sector as usize;
        for n in 0..EXTENDED_BOOT_SECTORS {
            let at = (EXTENDED_BOOT_FIRST_SECTOR + n) as usize * bytes_per_sector;
            // A short slice is a region the read did not cover, which is the read's to
            // report rather than this function's.
            let Some(found) = covered
                .get(at..at + bytes_per_sector)
                .and_then(extended_boot_signature)
            else {
                return;
            };
            if found != EXTENDED_BOOT_SIGNATURE {
                out.push(ReadError::BadExtendedBootSignature {
                    sector: region + EXTENDED_BOOT_FIRST_SECTOR + n,
                    found,
                    expected: EXTENDED_BOOT_SIGNATURE,
                });
                return;
            }
        }
    }

    /// Which field of the backup boot sector describes a different volume from the main one,
    /// or `None` where the two agree.
    ///
    /// The two fields outside the region's checksum are excluded, and that exclusion is the
    /// whole reason this compares fields rather than bytes: a mounted driver marks the volume
    /// dirty and updates how full it is in the main region alone, so a byte comparison would
    /// report every volume that has ever been written to.
    fn backup_differs(&self, copy: &MainBootSector) -> Option<String> {
        let main = &self.boot;
        // Compared exhaustively through a destructure, so a field added to the boot sector is
        // a compile error here rather than a field the backup is silently allowed to differ in.
        let MainBootSector {
            jump_boot,
            file_system_name,
            partition_offset,
            volume_length,
            fat_offset,
            fat_length,
            cluster_heap_offset,
            cluster_count,
            first_cluster_of_root,
            volume_serial,
            file_system_revision,
            volume_flags: _,
            bytes_per_sector_shift,
            sectors_per_cluster_shift,
            number_of_fats,
            drive_select,
            percent_in_use: _,
            boot_code,
        } = copy;
        let fields: [(&'static str, bool); 15] = [
            ("JumpBoot", *jump_boot == main.jump_boot),
            ("FileSystemName", *file_system_name == main.file_system_name),
            (
                "PartitionOffset",
                *partition_offset == main.partition_offset,
            ),
            ("VolumeLength", *volume_length == main.volume_length),
            ("FatOffset", *fat_offset == main.fat_offset),
            ("FatLength", *fat_length == main.fat_length),
            (
                "ClusterHeapOffset",
                *cluster_heap_offset == main.cluster_heap_offset,
            ),
            ("ClusterCount", *cluster_count == main.cluster_count),
            (
                "FirstClusterOfRootDirectory",
                *first_cluster_of_root == main.first_cluster_of_root,
            ),
            ("VolumeSerialNumber", *volume_serial == main.volume_serial),
            (
                "FileSystemRevision",
                *file_system_revision == main.file_system_revision,
            ),
            (
                "BytesPerSectorShift",
                *bytes_per_sector_shift == main.bytes_per_sector_shift,
            ),
            (
                "SectorsPerClusterShift",
                *sectors_per_cluster_shift == main.sectors_per_cluster_shift,
            ),
            ("NumberOfFats", *number_of_fats == main.number_of_fats),
            ("DriveSelect", *drive_select == main.drive_select),
        ];
        if let Some((field, _)) = fields.iter().find(|(_, same)| !*same) {
            return Some(format!("{field} differs from the main region's"));
        }
        (*boot_code != main.boot_code)
            .then(|| "BootCode differs from the main region's".to_string())
    }

    /// Record the two states a driver leaves in `VolumeFlags`, and the flag that names a table
    /// the volume does not have.
    ///
    /// The two states are cosmetic. The bits are the format correctly recording something that happened
    /// to the volume, so the message says what each means rather than which field held it: a
    /// caller told "the volume was not cleanly unmounted" knows what to do, and one told that
    /// a flag word is `0x0002` does not.
    fn check_volume_state(&self, out: &mut Deviations) {
        if self.volume_dirty() {
            out.push(ReadError::VolumeDirty);
        }
        if self.media_failure() {
            out.push(ReadError::MediaFailure);
        }
        // A volume with a second table is refused before this is asked.
        if self.boot.volume_flags & VOLUME_FLAG_ACTIVE_FAT != 0 {
            out.push(ReadError::ActiveTableAbsent);
        }
    }

    /// Record a minor revision of the format this reader does not know.
    ///
    /// The major half is the refusal, and it is applied where the rest of the boot sector is
    /// judged, so the classifier and the reader answer together. The minor half is the weaker
    /// case the format asks an implementation to honour: every structure is the one this
    /// reader knows, and something in the volume may mean more than it appears to.
    fn check_revision(&self, out: &mut Deviations) {
        let minor = self.boot.minor_revision();
        if minor != FILE_SYSTEM_MINOR_REVISION {
            out.push(ReadError::UnknownMinorRevision { minor });
        }
    }

    /// How long the root directory's chain is, in bytes.
    ///
    /// The format records no entry for the root, so there is no length field to read: the root
    /// is exactly as long as the chain the boot sector's first cluster begins. Measured at open
    /// so every later question about the root has a length to answer with.
    ///
    /// A chain that cannot be followed further ends the root after the clusters before the
    /// fault, as it ends any directory, and the fault comes back beside the length.
    fn measure_root(&mut self) -> Result<(u64, Option<ReadError>), ReadError> {
        let start = self.layout.first_cluster_of_root;
        let mut clusters = 1u64;
        let mut current = start;
        // The clusters the chain has held, so one it returns to ends the measure at the
        // first repeat. The set costs what the root holds.
        let mut held = ClusterSet::new(self.layout.cluster_count);
        held.insert(start);
        let fault = loop {
            match self.next_cluster(current) {
                Ok(None) => break None,
                Ok(Some(next)) => {
                    if !held.insert(next) {
                        break Some(ReadError::ChainTooLong {
                            start,
                            clusters: self.layout.cluster_count,
                        });
                    }
                    clusters += 1;
                    current = next;
                }
                Err(e @ ReadError::Io { .. }) => return Err(e),
                Err(fault) => break Some(fault),
            }
        };
        Ok((clusters * u64::from(self.layout.bytes_per_cluster), fault))
    }

    /// Read the root directory's describing entries and load what they name.
    ///
    /// Three entries are found here and nowhere else: the allocation bitmap's, the up-case
    /// table's, and the volume label's. The first two are what a driver must have before it can
    /// allocate anything or compare any name, so a volume whose root describes no such thing is
    /// a deviation the policy answers for. A root that could not be read to its end may describe
    /// it past where the read stopped, and that fault is the deviation.
    fn load_residents(&mut self, out: &mut Deviations) -> Result<(), ReadError> {
        let root = self.root();
        let mut bitmap: Option<AllocationBitmapEntry> = None;
        let mut upcase: Option<UpcaseTableEntry> = None;
        let mut label: Option<VolumeLabelEntry> = None;

        // Only the critical primary entries are looked at. A set's secondary entries can never
        // be one of these — the type byte's secondary bit says so — so stepping over them by
        // that bit alone finds the residents without assembling a single name.
        //
        // The first of each kind is what a driver takes, so it is what this takes; a second
        // is storage nothing reads, and is reported rather than stepped over in silence. The
        // reports go straight into `out`, whose bound is the caller's: a root directory can
        // hold a duplicate in nearly every slot it has.
        //
        // A duplicate is a deviation a strict open refuses, and the open would refuse on it
        // whatever followed, so a strict open stops at the first one rather than reading the
        // rest of the directory for a verdict already reached. A lenient open reads on, since
        // the residents it needs may sit after any number of them.
        let stops = self.policy.is_fatal(
            ReadError::DuplicateRootEntry {
                index: 0,
                entry_type: "",
            }
            .anomaly()
            .severity,
        );
        let mut refused = false;
        let fault = self.for_each_slot::<ReadError>(&root, None, |_, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    out.listed(|held| held.listed(&rests, Some(b"")));
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let entry_type = slot.entry_type();
            if entry_type.is_end_of_directory() && !slot.mark_lost {
                return Ok(ControlFlow::Break(()));
            }
            if !entry_type.in_use() || entry_type.is_secondary() {
                return Ok(ControlFlow::Continue(()));
            }
            let named = match entry_type {
                EntryType::ALLOCATION_BITMAP => match bitmap {
                    None => {
                        bitmap = Some(AllocationBitmapEntry::read_from(&slot.bytes)?);
                        None
                    }
                    Some(_) => Some("allocation bitmap"),
                },
                EntryType::UPCASE_TABLE => match upcase {
                    None => {
                        upcase = Some(UpcaseTableEntry::read_from(&slot.bytes)?);
                        None
                    }
                    Some(_) => Some("up-case table"),
                },
                EntryType::VOLUME_LABEL => match label {
                    None => {
                        label = Some(VolumeLabelEntry::read_from(&slot.bytes)?);
                        None
                    }
                    Some(_) => Some("volume label"),
                },
                _ => None,
            };
            if let Some(named) = named {
                out.push(ReadError::DuplicateRootEntry {
                    index: slot.index,
                    entry_type: named,
                });
                if stops {
                    refused = true;
                    return Ok(ControlFlow::Break(()));
                }
            }
            Ok(ControlFlow::Continue(()))
        })?;
        // The root's storage ending at a fault is a deviation the open met, like the others.
        if let Some(fault) = fault {
            out.push(fault.clone());
            self.root_read_fault = Some(Box::new(fault));
        }
        if refused {
            return Ok(());
        }
        let whole = self.root_chain_fault.is_none() && self.root_read_fault.is_none();
        for (described, resident) in [
            (bitmap.is_some(), "allocation bitmap"),
            (upcase.is_some(), "up-case table"),
        ] {
            if whole && !described {
                out.push(ReadError::MissingResident { resident });
            }
        }

        self.layout.bitmap_bytes = 0;
        if let Some(bitmap) = bitmap {
            self.load_bitmap(&bitmap, out);
        }
        self.layout.upcase_bytes = 0;
        if let Some(upcase) = upcase {
            self.layout.upcase_cluster = upcase.first_cluster;
            self.layout.upcase_bytes = upcase.data_length;
            if let Some(table) = self.load_upcase(&upcase, out)? {
                self.upcase = table;
                self.upcase_read = true;
            }
        }
        self.label = label.and_then(|entry| self.label_of(&entry, out));
        Ok(())
    }

    /// Take where the allocation bitmap is from the entry describing it, holding what the entry
    /// says to the volume's one table and cluster count.
    fn load_bitmap(&mut self, bitmap: &AllocationBitmapEntry, out: &mut Deviations) {
        // The identifier says which of two bitmaps an entry is, and a volume has two only
        // where it has two allocation tables. This reader reads the one-table volume alone,
        // whose one bitmap is the first, so an entry naming itself the second contradicts the
        // boot sector's table count. The seven bits above it are reserved, a separate remark.
        if bitmap.bitmap_flags & BITMAP_IDENTIFIER != 0 {
            out.push(ReadError::SecondBitmap);
        }
        let reserved = bitmap.bitmap_flags & !BITMAP_IDENTIFIER;
        if reserved != 0 {
            out.push(ReadError::BitmapReservedFlags { bits: reserved });
        }

        // A bitmap is one bit per cluster. A shorter one addresses fewer clusters than the
        // volume has, and a longer one is a length that is not this bitmap's.
        let want = u64::from(self.layout.cluster_count).div_ceil(8);
        if bitmap.data_length != want {
            out.push(ReadError::BitmapWrongSize {
                bytes: bitmap.data_length,
                clusters: self.layout.cluster_count,
            });
        }
        // A bitmap beginning outside the heap is one no question can be asked of. It is a
        // deviation the open met, and the bitmap is held as covering nothing, so a scan says
        // it once here where it would otherwise say it of every stream.
        let reachable = self
            .layout
            .cluster_start_sector(bitmap.first_cluster)
            .is_some();
        if !reachable {
            out.push(ReadError::ClusterOutOfRange {
                cluster: bitmap.first_cluster,
            });
        }
        self.bitmap = Resident {
            first_cluster: bitmap.first_cluster,
            bytes: if reachable { bitmap.data_length } else { 0 },
        };
        self.layout.bitmap_cluster = bitmap.first_cluster;
        self.layout.bitmap_bytes = bitmap.data_length;
    }

    /// The name a volume label entry carries, or `None` where it carries none.
    ///
    /// Two fields are judged rather than taken. `CharacterCount` runs 0 to 11, and a larger
    /// one names units the field does not have — so it is reported and the field is read to
    /// its end, which is the only thing there is to read. A label carrying `U+0000` is one
    /// every implementation that reads the field as terminated rather than counted would read
    /// differently, so it is reported and answered `None`. A label carrying a character a name
    /// may not hold is reported and handed back, and so is one that is not well-formed
    /// UTF-16, read with a replacement character where a unit pairs with nothing. This
    /// crate's writer refuses to produce any of them, so the two ends of each rule match.
    ///
    /// An over-long count on an unnamed volume is what makes the second check earn its place.
    /// The field of an unnamed volume is eleven zero units, so clamping alone would turn "no
    /// name" into a name of eleven NULs.
    fn label_of(&self, entry: &VolumeLabelEntry, out: &mut Deviations) -> Option<Vec<u8>> {
        let mut count = usize::from(entry.character_count);
        if count > MAX_LABEL_UNITS {
            out.push(ReadError::LabelTooLong {
                count: entry.character_count,
                limit: MAX_LABEL_UNITS,
            });
            count = MAX_LABEL_UNITS;
        }
        if count == 0 {
            return None;
        }
        let units = &entry.label[..count];
        if units.contains(&0) {
            out.push(ReadError::LabelNulUnit);
            return None;
        }
        // A label reserves the characters a name does. One holding them is the volume's
        // own statement of its name, so it is handed back, and the character is reported.
        if let Some(ch) = char::decode_utf16(units.iter().copied())
            .filter_map(Result::ok)
            .find(|ch| is_reserved_name_char(*ch))
        {
            out.push(ReadError::LabelForbiddenCharacter { ch });
        }
        let (label, well_formed) = decode_utf16(units);
        if !well_formed {
            out.push(ReadError::IllFormedLabel);
        }
        Some(label)
    }

    /// The folding the volume's up-case table describes, or `None` where the table cannot be
    /// read.
    ///
    /// The checksum is verified and a mismatch reported, and the table is decoded either way.
    /// That is the honest answer to a table whose checksum fails under a lenient read: the
    /// bytes are still the volume's own statement about how its names compare, and folding
    /// through a table this crate happens to carry would answer a question about *this* volume
    /// with a fact about another one. A table that cannot be read at all leaves the 128
    /// mappings the format fixes for every volume, which is as much of this one's folding as is
    /// known.
    fn load_upcase(
        &mut self,
        entry: &UpcaseTableEntry,
        out: &mut Deviations,
    ) -> Result<Option<UpcaseTable>, ReadError> {
        if entry.data_length > MAX_UPCASE_BYTES {
            out.push(ReadError::UpcaseTooLong {
                bytes: entry.data_length,
                limit: MAX_UPCASE_BYTES,
            });
            return Ok(None);
        }
        let bytes = match self.read_chain(entry.first_cluster, entry.data_length) {
            Ok((bytes, met)) => {
                self.upcase_listed = met;
                bytes
            }
            // The source failing is not the volume's to answer for.
            Err(e) if e.anomaly().category == Category::Source => return Err(e),
            // A table whose clusters cannot be followed is a deviation the open met.
            Err(e) => {
                out.push(e);
                return Ok(None);
            }
        };
        let computed = upcase_checksum(&bytes);
        if computed != entry.table_checksum {
            out.push(ReadError::UpcaseChecksumMismatch {
                computed,
                stored: entry.table_checksum,
            });
        }
        // A trailing odd byte is half a code unit and states nothing, so it is dropped rather
        // than paired with whatever follows the table.
        let units: Vec<u16> = (0..bytes.len() / 2)
            .map(|n| get_u16(&bytes, n * 2))
            .collect();
        let table = UpcaseTable::new(&units);
        // A volume may carry its own folding for every character but the first 128, whose
        // mappings the format fixes. A checksum that holds says the table is the one recorded,
        // not that it folds ASCII as every exFAT does, so the mappings are held to that as
        // well — and the table is kept as the volume's own either way, which is the folding a
        // lenient read of this volume answers with.
        if let Some((character, maps_to)) = table.mandatory_deviation() {
            out.push(ReadError::UpcaseMandatoryMapping { character, maps_to });
        }
        Ok(Some(table))
    }

    // -- the listed bytes ---------------------------------------------------------------

    /// `read`, asking nothing of the ranges the reader was told are bad: for what looks at the
    /// volume's records and hands back nothing that rests on them.
    fn unasked<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        let listed = std::mem::replace(&mut self.listed, Listed::none());
        let out = read(self);
        self.listed = listed;
        out
    }

    /// How far into the volume `sector` begins.
    fn byte_of(&self, sector: u64) -> u64 {
        sector.saturating_mul(u64::from(self.layout.bytes_per_sector))
    }

    /// How far into the volume the allocation table's entry for `cluster` is.
    fn link_place(&self, cluster: u32) -> u64 {
        self.byte_of(u64::from(self.layout.fat_offset)) + u64::from(cluster) * TABLE_ENTRY_SIZE
    }

    /// The listed bytes the allocation table's entry for `cluster` is read from.
    fn listed_link(&self, cluster: u32) -> Vec<BadRange> {
        let place = self.link_place(cluster);
        self.listed.within(place, TABLE_ENTRY_SIZE).collect()
    }

    /// The listed bytes the two entries `node` was read from are in.
    fn listed_entry(&self, node: &Node) -> Vec<BadRange> {
        const ONE: u64 = DIR_ENTRY_SIZE as u64;
        let Some(EntryPlace { file, stream }) = node.entry_at else {
            return Vec::new();
        };
        if stream == file + ONE {
            return self.listed.within(file, 2 * ONE).collect();
        }
        let stream = self.listed.within(stream, ONE);
        self.listed.within(file, ONE).chain(stream).collect()
    }

    /// What a listing of directory `node` rests on before any of its storage is read: the entries
    /// that name it, where those are in listed bytes.
    fn rests_on_entry(&self, node: &Node) -> Option<Rests> {
        let met = self.listed_entry(node);
        let place = node.entry_at?;
        (!met.is_empty()).then(|| Rests {
            what: "the directory's own entry",
            met,
            at: Location::at_sector(place.file / u64::from(self.layout.bytes_per_sector)),
            again: false,
        })
    }

    /// Hold what the listing of the directory at `path` rests on to the listed ranges, for a
    /// read that is not a directory parse, whose deviations are its own.
    fn hold_directory(&mut self, rests: &Rests, path: Option<&[u8]>) -> Result<(), ReadError> {
        self.holding(|_, deviations| deviations.listed(rests, path))
    }

    /// [`next_cluster`](Self::next_cluster), for a read of a stream's bytes, adding to `doubts`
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

    /// Hold the bytes `given` of file `node` to the entries they were found by, which leave all
    /// of them in doubt where those are in listed bytes.
    fn hold_entry(&mut self, node: &Node, given: Range<u64>) -> Result<(), ReadError> {
        let met = self.listed_entry(node);
        let len = given.end.saturating_sub(given.start);
        let what = "the file's directory entry";
        Ok(self
            .passed
            .hold_made(self.policy, what, met, given.start, len)?)
    }

    /// Hold the `len` bytes of a file from `place` on to the links its chain was followed through
    /// to reach them, each of which leaves in doubt all that is past it. A run its stream declares
    /// consecutive is found by no link.
    fn hold_links(&mut self, storage: Storage, place: u64, len: u64) -> Result<(), ReadError> {
        if !matches!(storage, Storage::Chain(_)) || self.chain_place.doubts.is_empty() {
            return Ok(());
        }
        let met = self.chain_place.doubts.iter().cloned();
        let what = "the chain of the file's clusters";
        Ok(self.passed.hold_made(self.policy, what, met, place, len)?)
    }

    /// Hold an answer that rests on how the volume folds names to the listed ranges.
    fn hold_folding(&mut self) -> Result<(), ReadError> {
        let described = |err: &ReadError| Anomaly {
            category: Category::UpcaseTable,
            detail: format!("{err}, so whether two names are one is in doubt"),
            ..err.anomaly()
        };
        let unit = self.layout.bytes_per_sector;
        let met = &self.upcase_listed;
        self.passed
            .hold_listed(self.policy, "the up-case table", met, described, unit)
    }

    /// The listed bytes that the bytes `asked` of the allocation bitmap are read from, and those
    /// of the links they are found by.
    fn listed_bitmap(
        &mut self,
        asked: Range<u64>,
    ) -> Result<impl Iterator<Item = BadRange>, ReadError> {
        if self.bitmap_doubts.is_none() {
            self.bitmap_doubts = Some(self.doubts_of_bitmap()?);
        }
        let doubts = self.bitmap_doubts.as_deref().unwrap_or_default();
        let from = doubts.partition_point(|doubt| doubt.until <= asked.start);
        Ok(doubts[from..]
            .iter()
            .take_while(move |doubt| doubt.bytes.start < asked.end)
            .filter(move |doubt| asked.start < doubt.bytes.end)
            .map(move |doubt| doubt.within(&asked)))
    }

    /// What the listed bytes leave in doubt of the allocation bitmap: the parts of it they hold,
    /// and all that is past each link of its chain in them.
    fn doubts_of_bitmap(&mut self) -> Result<Vec<BitmapDoubt>, ReadError> {
        if self.listed.is_empty() {
            return Ok(Vec::new());
        }
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let total = self.bitmap_bytes();
        self.bitmap_chain()?;
        let chain = self.bitmap_chain.as_ref().expect("just resolved");
        // The clusters whose links were followed: all but the last, whose link is read only where
        // it is what ends the chain early.
        let followed = match chain.fault {
            Some(_) => chain.held,
            None => chain.held.saturating_sub(1),
        };
        let mut found: Vec<(Range<u64>, BadRange, bool)> = Vec::new();
        for (n, &(index, first)) in chain.runs.iter().enumerate() {
            let end = chain.runs.get(n + 1).map_or(chain.held, |&(next, _)| next);
            let Some(sector) = self.layout.cluster_start_sector(first) else {
                continue;
            };
            let (place, from) = (self.byte_of(sector), index * bytes_per_cluster);
            let held = (end * bytes_per_cluster).min(total).saturating_sub(from);
            for met in self.listed.within(place, held) {
                let part = self.listed.in_file(&met, place, from);
                found.push((part.offset..part.offset + part.length, met, false));
            }
            let links = end.min(followed).saturating_sub(index);
            let place = self.link_place(first);
            for met in self.listed.within(place, links * TABLE_ENTRY_SIZE) {
                let link = self.listed.in_file(&met, place, 0).offset / TABLE_ENTRY_SIZE;
                found.push(((index + link + 1) * bytes_per_cluster..u64::MAX, met, true));
            }
        }
        found.sort_by_key(|(bytes, ..)| bytes.start);
        let mut until = 0;
        let doubts = found.into_iter().map(|(bytes, met, is_link)| {
            until = bytes.end.max(until);
            BitmapDoubt {
                bytes,
                until,
                met,
                is_link,
            }
        });
        Ok(doubts.collect())
    }

    // -- byte-level access --------------------------------------------------------------

    /// `count` sectors from `first`, refusing a range the volume does not describe.
    ///
    /// The bound is the volume's own length, so a structure naming a sector past the
    /// filesystem is answered rather than read out of whatever follows it in the source. A
    /// sector the volume has and the source does not is [`ReadError::SourceEnds`].
    fn read_sectors(&mut self, first: u64, count: u64) -> Result<Vec<u8>, ReadError> {
        let out_of_range = || ReadError::BadBootSector {
            detail: format!("sector {first} is past the volume's {} sectors", {
                self.layout.volume_length
            }),
        };
        let end = first
            .checked_add(count)
            .filter(|end| *end <= self.layout.volume_length)
            .ok_or_else(out_of_range)?;
        if end > self.held_sectors {
            return Err(self.source_ends(first.max(self.held_sectors)));
        }
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let offset = offset_of(self.base, first, bytes_per_sector).ok_or_else(out_of_range)?;
        let len = usize::try_from(count * bytes_per_sector).map_err(|_| out_of_range())?;
        Ok(read_exact_at(&mut self.src, offset, len)?)
    }

    /// The source ending before `sector`, named with the part of the volume it is in.
    fn source_ends(&self, sector: u64) -> ReadError {
        let region = if sector < u64::from(self.layout.fat_offset) {
            BOOT_REGIONS
        } else if sector < u64::from(self.layout.cluster_heap_offset) {
            TABLE_REGION
        } else {
            HEAP_REGION
        };
        ReadError::SourceEnds { sector, region }
    }

    /// [`read_sectors`](Self::read_sectors), reading as many of them as the source holds: the
    /// bytes of the sectors before its end, beside what the rest is refused with.
    fn read_held(
        &mut self,
        first: u64,
        count: u64,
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

    /// Cluster `n`'s bytes.
    fn read_cluster(&mut self, n: u32) -> Result<Vec<u8>, ReadError> {
        let first = self
            .layout
            .cluster_start_sector(n)
            .ok_or(ReadError::ClusterOutOfRange { cluster: n })?;
        self.read_sectors(first, u64::from(self.layout.sectors_per_cluster()))
    }

    /// Where the allocation bitmap's clusters are, as [`BitmapChain`] holds them, as far as the
    /// volume has clusters for it to describe.
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] where the source fails. A chain that ends early is held with its
    /// fault, for whoever asks past it.
    fn bitmap_chain(&mut self) -> Result<&BitmapChain, ReadError> {
        if self.bitmap_chain.is_none() {
            let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
            let start = self.bitmap.first_cluster;
            let wanted = self.bitmap_bytes().div_ceil(bytes_per_cluster);
            let mut chain = BitmapChain {
                runs: Vec::new(),
                held: 0,
                fault: None,
            };
            let mut seen = ClusterSet::new(self.layout.cluster_count);
            let mut current = start;
            while chain.held < wanted {
                if !seen.insert(current) {
                    chain.fault = Some(ReadError::ChainTooLong {
                        start,
                        clusters: self.layout.cluster_count,
                    });
                    break;
                }
                let follows = chain.runs.last().is_some_and(|&(at, first)| {
                    u64::from(first) + (chain.held - at) == u64::from(current)
                });
                if !follows {
                    chain.runs.push((chain.held, current));
                }
                chain.held += 1;
                if chain.held == wanted {
                    break;
                }
                current = match self.next_cluster(current) {
                    Ok(Some(next)) => next,
                    Ok(None) => {
                        chain.fault = Some(ReadError::StreamTooShort {
                            start,
                            declared: self.bitmap.bytes,
                            held: chain.held * bytes_per_cluster,
                        });
                        break;
                    }
                    Err(e @ ReadError::Io { .. }) => return Err(e),
                    Err(fault) => {
                        chain.fault = Some(fault);
                        break;
                    }
                };
            }
            self.bitmap_chain = Some(chain);
        }
        Ok(self.bitmap_chain.as_ref().expect("just resolved"))
    }

    /// The bytes of the bitmap that describe a cluster the volume has: its recorded length,
    /// held to one bit per cluster.
    fn bitmap_bytes(&self) -> u64 {
        self.bitmap
            .bytes
            .min(u64::from(self.layout.cluster_count).div_ceil(8))
    }

    /// Whether the bitmap reaches the volume's last cluster. One that does not counts none of
    /// those past it, and a count that leaves clusters out is no account of what is free.
    fn bitmap_is_whole(&self) -> bool {
        self.bitmap_bytes() == u64::from(self.layout.cluster_count).div_ceil(8)
    }

    /// The cluster at `index` of the allocation bitmap.
    fn bitmap_cluster(&mut self, index: u64) -> Result<u32, ReadError> {
        let chain = self.bitmap_chain()?;
        if index >= chain.held {
            return Err(chain.fault.clone().unwrap_or(ReadError::StreamTooShort {
                start: self.bitmap.first_cluster,
                declared: self.bitmap.bytes,
                held: index,
            }));
        }
        let run = chain.runs.partition_point(|&(at, _)| at <= index) - 1;
        let (at, first) = chain.runs[run];
        // Within the run, so within the clusters the chain was followed through.
        Ok(first + (index - at) as u32)
    }

    /// The allocation table's entry for `cluster`.
    ///
    /// Read through a one-sector window, so a chain walk pays one read per table sector rather
    /// than one per cluster.
    fn table_entry(&mut self, cluster: u32) -> Result<u32, ReadError> {
        // The table has an entry for every cluster and for the two reserved numbers ahead of
        // them, and `layout_from_boot` has already established it is long enough for that.
        if cluster < FIRST_CLUSTER || cluster - FIRST_CLUSTER >= self.layout.cluster_count {
            return Err(ReadError::ClusterOutOfRange { cluster });
        }
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let offset = u64::from(cluster) * 4;
        let sector = u64::from(self.layout.fat_offset) + offset / bytes_per_sector;
        // An entry is four bytes at a four-byte-aligned offset, so it lies wholly within one
        // sector however large the sector is.
        let within = (offset % bytes_per_sector) as usize;

        let stale = match &self.fat_window {
            Some((at, _)) => *at != sector,
            None => true,
        };
        if stale {
            let buf = self.read_sectors(sector, 1)?;
            self.fat_window = Some((sector, buf));
        }
        let (_, buf) = self.fat_window.as_ref().expect("just loaded");
        // Bounded before the accessor, which indexes: a sector shorter than the offset the
        // arithmetic reached is a volume whose sector size and table length disagree.
        if within + 4 > buf.len() {
            return Err(ReadError::ClusterOutOfRange { cluster });
        }
        Ok(get_u32(buf, within))
    }

    /// Whether the allocation bitmap says `cluster` is in use, or `None` where the bitmap does
    /// not cover the cluster.
    ///
    /// A cluster past the bitmap's length is one it says nothing of, which is not its saying
    /// no. The length and the bitmap's place are checked at open, so a volume that reaches
    /// `None` is one already reported.
    fn is_allocated(&mut self, cluster: u32) -> Result<Option<bool>, ReadError> {
        if cluster < FIRST_CLUSTER || cluster - FIRST_CLUSTER >= self.layout.cluster_count {
            return Err(ReadError::ClusterOutOfRange { cluster });
        }
        let bit = u64::from(cluster - FIRST_CLUSTER);
        let at = bit / 8;
        if at >= self.bitmap_bytes() {
            return Ok(None);
        }
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let index = at / bytes_per_cluster;
        let holding = self.bitmap_cluster(index)?;
        let within_cluster = at % bytes_per_cluster;
        let Some(cluster_sector) = self.layout.cluster_start_sector(holding) else {
            return Err(ReadError::ClusterOutOfRange { cluster: holding });
        };
        let sector = cluster_sector + within_cluster / bytes_per_sector;
        let within = (within_cluster % bytes_per_sector) as usize;

        let stale = match &self.bitmap_window {
            Some((cached, _)) => *cached != sector,
            None => true,
        };
        if stale {
            let buf = self.read_sectors(sector, 1)?;
            self.bitmap_window = Some((sector, buf));
        }
        let (_, buf) = self.bitmap_window.as_ref().expect("just loaded");
        let byte = buf.get(within).copied().unwrap_or(0);
        Ok(Some(byte & (1 << (bit % 8)) != 0))
    }

    /// The cluster that follows `cluster` in its chain, or `None` where the chain ends.
    ///
    /// The bad-cluster mark is named rather than left to the range test that would also
    /// refuse it: a chain reaching one is a chain into storage a driver was told to leave
    /// alone, and the number it holds is not a cluster that happens to be too high.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, ReadError> {
        let entry = self.table_entry(cluster)?;
        if entry == super::ondisk::END_OF_CHAIN {
            return Ok(None);
        }
        if entry == BAD_CLUSTER {
            return Err(ReadError::BadClusterInChain { cluster: entry });
        }
        if entry < FIRST_CLUSTER || entry - FIRST_CLUSTER >= self.layout.cluster_count {
            return Err(ReadError::BadChainEntry { cluster, entry });
        }
        Ok(Some(entry))
    }

    /// The cluster at `index` in the chain beginning at `start`, or `None` where the chain is
    /// shorter than that.
    ///
    /// Resumes from [`chain_place`](Self::chain_place) where it can, so reading one file in
    /// order costs one pass over its chain rather than one per call.
    fn chain_cluster(&mut self, start: u32, index: u64) -> Result<Option<u32>, ReadError> {
        let clusters = self.layout.cluster_count;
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

    /// The cluster holding byte `index * bytes_per_cluster` of `storage`, or `None` where the
    /// stream is shorter than that.
    ///
    /// This is the one place the two run shapes become one answer: a declared consecutive run
    /// is arithmetic and a chain is a walk, and every read above here asks this rather than
    /// asking which shape it has.
    fn stream_cluster(&mut self, storage: Storage, index: u64) -> Result<Option<u32>, ReadError> {
        match storage {
            Storage::None => Ok(None),
            Storage::Contiguous(first) => {
                // A run that leaves the heap is refused rather than wrapped: the sum is
                // computed in 64 bits and the bound is the heap's own last cluster.
                let n = u64::from(first) + index;
                match u32::try_from(n) {
                    Ok(n)
                        if n >= FIRST_CLUSTER && n - FIRST_CLUSTER < self.layout.cluster_count =>
                    {
                        Ok(Some(n))
                    }
                    _ => Err(ReadError::ClusterOutOfRange {
                        cluster: u32::try_from(n).unwrap_or(u32::MAX),
                    }),
                }
            }
            Storage::Chain(start) => self.chain_cluster(start, index),
        }
    }

    /// `len` bytes from the chain beginning at `first`, and the listed bytes they were read from
    /// or found by.
    ///
    /// For a resident, whose length a caller has already bounded. Everything else streams.
    fn read_chain(&mut self, first: u32, len: u64) -> Result<(Vec<u8>, Vec<BadRange>), ReadError> {
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let mut out = Vec::new();
        let mut met = Vec::new();
        let mut index = 0u64;
        while (out.len() as u64) < len {
            let Some(cluster) = self.chain_cluster(first, index)? else {
                return Err(ReadError::StreamTooShort {
                    start: first,
                    declared: len,
                    held: index * bytes_per_cluster,
                });
            };
            let bytes = self.read_cluster(cluster)?;
            let take = bytes
                .len()
                .min(usize::try_from(len - out.len() as u64).unwrap_or(usize::MAX));
            out.extend_from_slice(&bytes[..take]);
            if let Some(sector) = self.layout.cluster_start_sector(cluster) {
                met.extend(self.listed.within(self.byte_of(sector), take as u64));
            }
            if (out.len() as u64) < len {
                met.extend(self.listed_link(cluster));
            }
            index += 1;
        }
        Ok((out, met))
    }

    // -- directories --------------------------------------------------------------------

    /// Hand every 32-byte slot of a directory's storage to `visit`, in order.
    ///
    /// What the slots up to the directory's end mark are read from, and what led to them, is
    /// handed to `visit` in front of them where it is in listed bytes. Nothing past the mark is a
    /// name, so what lies there is not asked about. A mark that is itself in listed bytes ends
    /// nothing, and its slot is handed on as [`mark_lost`](Slot::mark_lost).
    ///
    /// One cluster is held at a time, so what this allocates is the volume's cluster size and
    /// not the directory's own length. That is the difference between a bound the *structure*
    /// implies and one a caller can rely on: a crafted directory whose chain spans the volume
    /// is the volume's size, and reading it whole would be an allocation the size of the image
    /// however tight a [`Limits`] the caller set.
    ///
    /// `visit` says whether to keep going, so a caller that has found what it came for stops
    /// rather than reading the rest of the chain.
    ///
    /// `read` is the clusters a traversal has read as directory storage, where the read is
    /// one of a traversal's: each cluster this reads joins it, and the storage ends at the
    /// first one already there.
    ///
    /// Storage that cannot be followed further ends the directory after the clusters before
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
        if let Some(rests) = self.rests_on_entry(node) {
            let _ = visit(self, Step::Listed(rests))?;
        }
        let Some(start) = node.storage.first_cluster() else {
            return Ok(None);
        };
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let slots_per_sector = u64::from(self.layout.bytes_per_sector) / DIR_ENTRY_SIZE as u64;
        // How many clusters the directory's length covers. The root's length was measured from
        // its chain at open, so every directory here has one. It is the length and not the
        // written length that bounds the slots: the format makes them one for a directory, and
        // where an image records them differently the allocation is what holds the entries,
        // as the pinned `fsck.exfat` reads it (observed).
        let clusters = node.data_length.div_ceil(bytes_per_cluster.max(1));

        let mut index = 0u32;
        // Clusters this read has been to. A chain returning to one never ends, and following
        // it to the directory's length would read the same clusters over, so a repeat ends
        // the chain the moment it is seen.
        //
        // The set is the answer this file gives that question everywhere it is asked, and
        // costs what the chain holds.
        let mut own = ClusterSet::new(self.layout.cluster_count);
        let mut current = Some(start);
        // Whether the end mark was met, and whether a link of the chain was in listed bytes.
        let mut ended = false;
        let mut doubted = false;

        for at in 0..clusters {
            let Some(cluster) = current else {
                return Ok(Some(ReadError::StreamTooShort {
                    start,
                    declared: node.data_length,
                    held: at * bytes_per_cluster,
                }));
            };
            if !own.insert(cluster) {
                return Ok(Some(ReadError::ChainTooLong {
                    start,
                    clusters: self.layout.cluster_count,
                }));
            }
            if let Some(read) = read.as_deref_mut()
                && !read.insert(cluster)
            {
                return Ok(Some(ReadError::CrossLinkedCluster { cluster }));
            }
            let Some(first_sector) = self.layout.cluster_start_sector(cluster) else {
                return Ok(Some(ReadError::ClusterOutOfRange { cluster }));
            };
            let (bytes, short) = self
                .read_held(first_sector, u64::from(self.layout.sectors_per_cluster()))
                .map_err(E::from)?;
            let place = self.byte_of(first_sector);
            // How many bytes the listing rests on, where that was asked.
            let mut held = 0;
            if !ended && !self.listed.is_empty() {
                (held, ended) = crate::walk::rests_on(&bytes, |at| {
                    self.listed.within(place + at as u64, 1).next().is_some()
                });
                let met: Vec<BadRange> = self.listed.within(place, held as u64).collect();
                if let Some(from) = met.first() {
                    let from = place + self.listed.in_file(from, place, 0).offset;
                    let rests = Rests {
                        what: "the directory's storage",
                        at: Location::at_sector(from / u64::from(self.layout.bytes_per_sector)),
                        met,
                        again: false,
                    };
                    let _ = visit(self, Step::Listed(rests))?;
                }
            }
            for (i, chunk) in bytes.as_chunks::<DIR_ENTRY_SIZE>().0.iter().enumerate() {
                let slot = Slot {
                    bytes: *chunk,
                    index,
                    cluster,
                    sector: first_sector + (i as u64) / slots_per_sector.max(1),
                    at: place + (i * DIR_ENTRY_SIZE) as u64,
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

            // A directory's length says which cluster is its last, except the root's, which is as
            // long as its chain: that the chain ends there is what its last link says.
            let followed = at + 1 < clusters || node.times.is_none();
            if !ended && followed && matches!(node.storage, Storage::Chain(_)) {
                let met = self.listed_link(cluster);
                if !met.is_empty() {
                    let rests = Rests {
                        what: "the chain of the directory's clusters",
                        met,
                        at: Location::at_cluster(cluster),
                        again: doubted,
                    };
                    doubted = true;
                    let _ = visit(self, Step::Listed(rests))?;
                }
            }

            // Only where there is another cluster to reach. Asking for the one past the last
            // is not free in either shape: a declared consecutive run's arithmetic refuses a
            // cluster outside the heap, so a directory ending on the heap's *last* cluster
            // would be refused for running past an end it never reached.
            if at + 1 == clusters {
                break;
            }
            let following = match node.storage {
                // A declared consecutive run is arithmetic, and the next cluster is refused
                // where it would leave the heap rather than read from wherever it landed.
                Storage::Contiguous(_) | Storage::None => self.stream_cluster(node.storage, at + 1),
                Storage::Chain(_) => self.next_cluster(cluster),
            };
            current = match following {
                Ok(following) => following,
                // Where the storage's next cluster would be, the table or the heap's end has
                // none to give, or the source ends before the table says: the storage's own
                // fault, and the end of what the directory holds.
                Err(
                    fault @ (ReadError::BadChainEntry { .. }
                    | ReadError::BadClusterInChain { .. }
                    | ReadError::ClusterOutOfRange { .. }
                    | ReadError::SourceEnds { .. }),
                ) => return Ok(Some(fault)),
                // The table could not be read, which is the source's failure.
                Err(e) => return Err(E::from(e)),
            };
        }
        Ok(None)
    }

    /// The entries of a directory, with names reassembled and every set checked.
    ///
    /// The volume label and the two residents are not among them: none is a name a consumer of
    /// a tree wants handed to it, and each is answered by its own accessor.
    ///
    /// Every name that *is* handed back is one a directory can hold. A name resolving to `.` or
    /// `..`, empty, or carrying a path separator or a NUL, is
    /// [`HostileName`](ReadError::HostileName) — an error under [`ReadPolicy::Strict`] and a
    /// finding a [`scan`](Self::scan) collects, never an entry in the returned list.
    ///
    /// The directory's storage is read a cluster at a time and never held whole, so what one
    /// call allocates is the entries it produces plus a single cluster. The entries themselves
    /// are bounded by [`Limits::max_walk_entries`] and by the volume's whole directory
    /// capacity, whichever is smaller.
    ///
    /// What is *read* is bounded three times over, because a declared length is a number an
    /// image supplies: at the end-of-directory marker, which is where the directory ends and
    /// where every driver stops; at
    /// [`MAX_DIRECTORY_BYTES`], which is the cap the format
    /// puts on one; and at the cluster heap, which is what any stream's bytes could occupy.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants when the directory's storage cannot be read,
    /// [`ReadError::WalkTooLarge`] when it holds more entries than that bound, and — under
    /// [`ReadPolicy::Strict`] — whichever deviation its entries carry.
    pub fn read_dir(&mut self, node: &Node) -> Result<Vec<Entry>, ReadError> {
        self.holding(|reader, deviations| reader.parse_dir(node, None, deviations, None))
    }

    /// A directory's entries gathered into a list, held to [`Limits::max_walk_entries`] and
    /// the volume's whole directory capacity. `path` is the directory's, where the caller knows
    /// it.
    fn parse_dir(
        &mut self,
        node: &Node,
        path: Option<&[u8]>,
        deviations: &mut OnDeviation<'_>,
        read: Option<&mut ClusterSet>,
    ) -> Result<Vec<Entry>, ReadError> {
        // The directory's own entries are held, and its storage is not: a crafted directory is
        // bounded by what a caller allowed rather than by how many clusters it chained
        // together. The structural half of the cap is the volume's whole directory capacity,
        // which a well-formed directory can never reach.
        let cap = self.limits.max_walk_entries.min(self.max_names());
        let mut out: Vec<Entry> = Vec::new();
        // Every name the directory answers to, folded through the volume's up-case table as a
        // lookup compares it, beside the set that first carried it. A second set carrying one
        // is reported once the whole directory is read, since `deviations` is the parser's
        // while it runs.
        let mut names: std::collections::HashMap<Vec<u16>, u32> = std::collections::HashMap::new();
        let mut repeats = Vec::new();
        // The entry set each of `out` is, for naming one after the directory is read.
        let mut indexes = Vec::new();
        self.parse_entries(node, path, deviations, read, |reader, entry, index| {
            if out.len() >= cap {
                return Err(ReadError::WalkTooLarge { limit: cap });
            }
            // A name read with a replacement character stands for units the text does not
            // hold, so it is neither held against the others nor held for them.
            let key = (!entry.ill_formed).then(|| reader.fold_name(&entry.name));
            match key.map(|key| names.entry(key)) {
                None => {}
                Some(std::collections::hash_map::Entry::Occupied(first)) => {
                    repeats.push((
                        index,
                        ReadError::IndistinguishableNames {
                            index,
                            first: *first.get(),
                        },
                    ));
                }
                Some(std::collections::hash_map::Entry::Vacant(slot)) => {
                    slot.insert(index);
                }
            }
            indexes.push(index);
            out.push(entry);
            Ok(ControlFlow::Continue(()))
        })?;
        for (index, repeat) in repeats {
            deviations.record(Location::at_entry(index), repeat)?;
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
    /// Each entry is handed to `each` as its set is completed, and `each` says whether to go
    /// on, so a lookup stops at the name it came for rather than reading the directory to its
    /// end. Nothing is held but the set in flight.
    fn parse_entries(
        &mut self,
        node: &Node,
        path: Option<&[u8]>,
        deviations: &mut OnDeviation<'_>,
        read: Option<&mut ClusterSet>,
        mut each: impl FnMut(&mut Self, Entry, u32) -> Result<ControlFlow<()>, ReadError>,
    ) -> Result<(), ReadError> {
        if !node.is_dir() {
            return Err(ReadError::NotADirectory { path: Vec::new() });
        }
        // The root is the one directory the format records no entry for, which is what
        // [`Node::times`] being `None` carries — so the identity is read off the node rather
        // than recomputed from where its bytes are. A subdirectory whose stream extension
        // names the root's first cluster is `Storage::Chain(root)` and is not the root, and a
        // bitmap, up-case or label entry inside it is misplaced like any other.
        let is_root = node.times.is_none();
        // The root's path is known to every read, and the open has said under it what the root
        // rests on.
        let path = if is_root { Some(&b""[..]) } else { path };
        let mut set: Option<PendingSet> = None;
        // The cluster the end-of-directory marker sat in, once one has been met.
        let mut ended: Option<u32> = None;
        let mut reported_after_end = false;

        let fault = self.for_each_slot::<ReadError>(node, read, |reader, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    deviations.listed(&rests, path)?;
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let at = slot.location();
            let entry_type = slot.entry_type();

            if let Some(marker) = ended {
                // The directory ends at the marker: every driver stops there, so what is
                // behind it is not the directory's content however far its declared length
                // runs. Reading on to that length is a courtesy a scan is owed and not a
                // traversal the format asks for, so it stops at the end of the cluster the
                // marker sat in — the one already in hand. That is what keeps the cost of
                // reading a directory the cost of what is in it: a length is a number an
                // image supplies, and a directory of two entries declaring the whole heap
                // would otherwise be read to the end of the heap.
                if slot.cluster != marker {
                    return Ok(ControlFlow::Break(()));
                }
                // A used slot past the marker is storage no reader reaches — including this
                // one, since yielding it would show a caller names that nothing else on the
                // volume can see. It is reported once rather than once per slot, and never
                // handed back.
                if !entry_type.is_end_of_directory() && !reported_after_end {
                    deviations.record(at, ReadError::EntriesAfterEnd { index: slot.index })?;
                    reported_after_end = true;
                }
                return Ok(ControlFlow::Continue(()));
            }

            // A set under assembly consumes the slots behind it. Anything that is not an
            // in-use secondary entry ends it short, and the slot is then read afresh below as
            // whatever it is — a set that stopped early must not swallow the entry after it.
            if let Some(pending) = set.as_mut() {
                if entry_type.in_use() && entry_type.is_secondary() {
                    pending.push(&slot);
                    if pending.is_complete() {
                        let finished = set.take().expect("just checked");
                        let index = finished.index;
                        if finished.benign {
                            reader.finish_benign_set(&finished, deviations)?;
                        } else if let Some(entry) = reader.finish_set(finished, deviations)? {
                            return each(reader, entry, index);
                        }
                    }
                    return Ok(ControlFlow::Continue(()));
                }
                let broken = set.take().expect("just checked");
                deviations.record(
                    Location::at_entry(broken.index),
                    ReadError::IncompleteEntrySet {
                        index: broken.index,
                        detail: format!(
                            "it declares {} entries behind it and {} follow",
                            broken.want,
                            broken.have()
                        ),
                    },
                )?;
            }

            if entry_type.is_end_of_directory() {
                // The names go on past a marker in listed bytes, whose slot is lost.
                ended = (!slot.mark_lost).then_some(slot.cluster);
                return Ok(ControlFlow::Continue(()));
            }
            // A slot whose in-use bit is clear is skipped and enumeration continues. It is not
            // an edge case: the second slot of every formatted volume's root directory is
            // exactly that, with the bitmap and the up-case table behind it.
            if !entry_type.in_use() {
                return Ok(ControlFlow::Continue(()));
            }
            if entry_type.is_secondary() {
                deviations.record(at, ReadError::StraySecondaryEntry { index: slot.index })?;
                return Ok(ControlFlow::Continue(()));
            }

            match entry_type {
                EntryType::FILE => {
                    let file = FileEntry::read_from(&slot.bytes)?;
                    if file.secondary_count == 0 {
                        deviations.record(
                            at,
                            ReadError::IncompleteEntrySet {
                                index: slot.index,
                                detail: "it declares no entries behind it, and a file needs a \
                                         stream extension and a name"
                                    .to_string(),
                            },
                        )?;
                        return Ok(ControlFlow::Continue(()));
                    }
                    set = Some(PendingSet::new(&slot, file.secondary_count, false));
                }
                // The three the root directory owns. Each is answered by its own accessor, so
                // none is a name in the tree — and one anywhere else is an entry the format
                // defines a single place for.
                EntryType::ALLOCATION_BITMAP
                | EntryType::UPCASE_TABLE
                | EntryType::VOLUME_LABEL => {
                    if !is_root {
                        let named = match entry_type {
                            EntryType::ALLOCATION_BITMAP => "allocation bitmap",
                            EntryType::UPCASE_TABLE => "up-case table",
                            _ => "volume label",
                        };
                        deviations.record(
                            at,
                            ReadError::MisplacedRootEntry {
                                index: slot.index,
                                entry_type: named,
                            },
                        )?;
                    }
                }
                // A benign primary heads a set as every primary does, through the generic template:
                // the format lets an implementation pass over one it does not recognize together
                // with the set behind it (documented), so its secondaries are its own rather than
                // strays, and what it allocates is claimed by a scan. The two the format defines
                // carry no secondaries, and the volume GUID's place is the root.
                other if other.is_benign() => {
                    let count = slot.bytes[1];
                    if other == EntryType::VOLUME_GUID {
                        if !is_root {
                            deviations.record(
                                at,
                                ReadError::MisplacedRootEntry {
                                    index: slot.index,
                                    entry_type: "volume GUID",
                                },
                            )?;
                        }
                        if count != 0 {
                            deviations.record(
                                at,
                                ReadError::VolumeGuidWithSecondaries {
                                    index: slot.index,
                                    count,
                                },
                            )?;
                        }
                    }
                    let pending = PendingSet::new(&slot, count, true);
                    if pending.is_complete() {
                        reader.finish_benign_set(&pending, deviations)?;
                    } else {
                        set = Some(pending);
                    }
                }
                other => {
                    deviations.record(
                        at,
                        ReadError::UnknownCriticalEntry {
                            index: slot.index,
                            entry_type: other.0,
                        },
                    )?;
                }
            }
            Ok(ControlFlow::Continue(()))
        })?;
        // The storage ended at a fault, after every cluster before it was read. The directory
        // holds what those clusters hold, and the fault answers to the policy as any
        // deviation does: a strict read stops at it, and a lenient one keeps the entries.
        if let Some(fault) = fault {
            deviations.chain_fault(fault)?;
        }

        // A directory whose last set runs past its end is a set that was never completed.
        if let Some(unfinished) = set {
            deviations.record(
                Location::at_entry(unfinished.index),
                ReadError::IncompleteEntrySet {
                    index: unfinished.index,
                    detail: format!(
                        "it declares {} entries behind it and the directory ends after {}",
                        unfinished.want,
                        unfinished.have()
                    ),
                },
            )?;
        }
        Ok(())
    }

    /// Read a complete set headed by a benign primary entry this reader does not interpret,
    /// through the generic template (documented): its checksum is held to its bytes, and
    /// what it and its benign secondaries allocate is handed to the scan.
    fn finish_benign_set(
        &mut self,
        set: &PendingSet,
        deviations: &mut OnDeviation<'_>,
    ) -> Result<(), ReadError> {
        let index = set.index;
        let stored = get_u16(&set.bytes, 2);
        let computed = entry_set_checksum(&set.bytes);
        if computed != stored {
            deviations.record(
                Location::at_entry(index),
                ReadError::SetChecksumMismatch {
                    index,
                    computed,
                    stored,
                },
            )?;
        }
        let (primary, secondaries) = set.bytes.split_at(DIR_ENTRY_SIZE);
        if let Some((storage, bytes)) = generic_allocation(primary, true) {
            deviations.claim(BenignAllocation {
                index,
                storage,
                bytes,
            });
        }
        for slot in secondaries.as_chunks::<DIR_ENTRY_SIZE>().0 {
            if EntryType(slot[0]).is_benign()
                && let Some((storage, bytes)) = generic_allocation(slot, false)
            {
                deviations.claim(BenignAllocation {
                    index,
                    storage,
                    bytes,
                });
            }
        }
        Ok(())
    }

    /// Turn a complete entry set into the one name it describes, or nothing where a deviation
    /// the policy tolerates leaves no name to hand back.
    fn finish_set(
        &mut self,
        set: PendingSet,
        deviations: &mut OnDeviation<'_>,
    ) -> Result<Option<Entry>, ReadError> {
        let at = Location::at_entry(set.index);
        let index = set.index;

        let computed = entry_set_checksum(&set.bytes);
        let file = FileEntry::read_from(&set.bytes)?;
        if computed != file.set_checksum {
            deviations.record(
                at,
                ReadError::SetChecksumMismatch {
                    index,
                    computed,
                    stored: file.set_checksum,
                },
            )?;
        }

        // The stream extension is the set's first secondary entry, and the format puts it
        // nowhere else: a set without one describes a file with no length and no allocation.
        let Some(stream_bytes) = set.bytes.get(DIR_ENTRY_SIZE..2 * DIR_ENTRY_SIZE) else {
            deviations.record(
                at,
                ReadError::IncompleteEntrySet {
                    index,
                    detail: "it holds no stream extension".to_string(),
                },
            )?;
            return Ok(None);
        };
        let Ok(stream) = StreamExtensionEntry::read_from(stream_bytes) else {
            deviations.record(
                at,
                ReadError::IncompleteEntrySet {
                    index,
                    detail: "its first secondary entry is not a stream extension".to_string(),
                },
            )?;
            return Ok(None);
        };

        // Every name entry of the set, in order. A benign secondary entry a vendor placed among
        // them is stepped over rather than read as name units.
        let mut units: Vec<u16> = Vec::new();
        for slot in set.bytes[2 * DIR_ENTRY_SIZE..]
            .as_chunks::<DIR_ENTRY_SIZE>()
            .0
        {
            let entry_type = EntryType(slot[0]);
            if entry_type == EntryType::FILE_NAME {
                let name = FileNameEntry::read_from(slot)?;
                units.extend_from_slice(&name.units);
            } else if !entry_type.is_benign() {
                deviations.record(
                    at,
                    ReadError::UnknownCriticalEntry {
                        index,
                        entry_type: entry_type.0,
                    },
                )?;
            } else if let Some((storage, bytes)) = generic_allocation(slot, false) {
                deviations.claim(BenignAllocation {
                    index,
                    storage,
                    bytes,
                });
            }
        }
        // Both directions of one comparison. The secondary count is defined as one plus the
        // name's entries, so a set is as long as its name and no longer: short of it there is
        // no name to hand back, and past it there are bytes the set's checksum covers and no
        // implementation reads.
        let want = usize::from(stream.name_length);
        if units.len() < want {
            deviations.record(
                at,
                ReadError::IncompleteEntrySet {
                    index,
                    detail: format!(
                        "its name is {want} code units and its entries carry {}",
                        units.len()
                    ),
                },
            )?;
            return Ok(None);
        }
        //
        // Counted in *entries* rather than in units, because the last entry of a name is
        // padded: a ten-unit name occupies one entry carrying fifteen units, and comparing
        // units would report every name whose length is not a multiple of fifteen.
        let carried = units.len() / NAME_UNITS_PER_ENTRY;
        let needed = want.div_ceil(NAME_UNITS_PER_ENTRY);
        if carried > needed {
            deviations.record(
                at,
                ReadError::ExcessNameEntries {
                    index,
                    want: needed,
                    have: carried,
                },
            )?;
        }
        if let Some(&unit) = units.get(want)
            && unit != 0
        {
            deviations.record(
                at,
                ReadError::NameRunsOn {
                    index,
                    length: stream.name_length,
                    unit,
                },
            )?;
        }
        units.truncate(want);

        // The hash is over the folded name, which is the form a lookup compares — so a hash
        // that disagrees is a file no driver trusting the field will find. Where the volume's
        // table could not be read, only a name folding by the mappings the format fixes has a
        // hash to compare.
        let known = self.upcase_read || units.iter().all(|&unit| unit < MANDATORY_UPCASE_UNITS);
        let computed = name_hash(&self.upcase.fold(&units));
        if known && computed != stream.name_hash {
            deviations.record(
                at,
                ReadError::NameHashMismatch {
                    index,
                    computed,
                    stored: stream.name_hash,
                },
            )?;
        }

        let (name, well_formed) = decode_utf16(&units);
        if !well_formed {
            deviations.record(at, ReadError::IllFormedName { index })?;
        }
        if is_hostile_component(&name) {
            deviations.record(at, ReadError::HostileName { index })?;
            // Never handed back, whatever the policy: a path built by joining this onto its
            // directory's would leave the tree.
            return Ok(None);
        }
        // What the format reserves in a name, which the writer refuses in one.
        if let Some(ch) = String::from_utf8_lossy(&name)
            .chars()
            .find(|&ch| is_reserved_name_char(ch))
        {
            deviations.record(
                at,
                ReadError::ReservedCharacter {
                    index,
                    code: u32::from(ch),
                },
            )?;
        }

        let node = self.node_of(&file, &stream, set.place, index, deviations)?;
        Ok(Some(Entry {
            name,
            node,
            ill_formed: !well_formed,
        }))
    }

    /// The node a file entry and its stream extension describe, with every field the format
    /// bounds held to its bound and what is incoherent about the pair reported.
    ///
    /// A length past a bound the format puts on it is also *clamped* to the bound. That is what
    /// makes the bounds bounds rather than remarks: a lenient read passes over every deviation
    /// here, and a length nothing narrowed would still drive the read that follows it. A length
    /// within them stands, whether or not the stream has the storage for it: what the storage
    /// lacks reads as zeros under a lenient policy.
    ///
    /// `place` is where the two entries are.
    fn node_of(
        &mut self,
        file: &FileEntry,
        stream: &StreamExtensionEntry,
        place: EntryPlace,
        index: u32,
        deviations: &mut OnDeviation<'_>,
    ) -> Result<Node, ReadError> {
        let at = Location::at_entry(index);
        let is_dir = file.attributes.contains(FileAttributes::DIRECTORY);

        // Eleven of the sixteen attribute bits are reserved, and a conformant volume has all
        // eleven clear.
        let reserved = file.attributes.bits() & !FileAttributes::DEFINED.bits();
        if reserved != 0 {
            deviations.record(
                at,
                ReadError::ReservedAttributes {
                    index,
                    bits: reserved,
                },
            )?;
        }
        self.check_times(file, index, deviations)?;

        // The format states the constraint in both directions — a first cluster of zero means
        // the stream owns nothing, and the only length a stream owning nothing has is zero —
        // so both directions are held to it. Neither is visible downstream on its own: a
        // length with no cluster reads as a file whose bytes cannot be reached, and a cluster
        // with no length reads as an ordinary empty file whose allocation a scan meets much
        // later, as clusters in use and reached by nothing.
        let unallocated = stream.first_cluster == 0 || stream.data_length == 0;
        let storage = if unallocated {
            if stream.first_cluster == 0 && stream.data_length != 0 {
                deviations.record(
                    at,
                    ReadError::StreamWithoutAllocation {
                        index,
                        declared: stream.data_length,
                    },
                )?;
            }
            if stream.first_cluster != 0 && stream.data_length == 0 {
                deviations.record(
                    at,
                    ReadError::AllocationWithoutLength {
                        index,
                        first_cluster: stream.first_cluster,
                    },
                )?;
            }
            if is_dir {
                // A directory needs a cluster to hold even the byte that ends it, so one with
                // no allocation is a directory nothing can be in — including the entries a
                // walk would otherwise report as absent.
                deviations.record(at, ReadError::DirectoryWithoutAllocation { index })?;
            }
            Storage::None
        } else {
            if stream.no_fat_chain() {
                Storage::Contiguous(stream.first_cluster)
            } else {
                Storage::Chain(stream.first_cluster)
            }
        };
        if let Some(cluster) = self.unplaced(storage) {
            deviations.record(at, ReadError::FirstClusterOutOfRange { index, cluster })?;
        }
        // The flags are judged whatever the stream holds, once what it addresses has been. The
        // writer's `stream_flags` rule, read from the other side: `AllocationPossible` is
        // required on every stream extension, empty or not, and `NoFatChain` describes an
        // allocation — it says the table holds no chain for these clusters — so set on a
        // stream with none it describes nothing.
        if stream.flags & SECONDARY_ALLOCATION_POSSIBLE == 0 {
            deviations.record(at, ReadError::AllocationNotPossible { index })?;
        }
        if unallocated && stream.no_fat_chain() {
            deviations.record(at, ReadError::NoFatChainWithoutAllocation { index })?;
        }

        let declared = self.bound_length(stream.data_length, is_dir, index, deviations)?;

        // The two lengths are one number on a volume this crate wrote and routinely differ on
        // a file a driver wrote. Which way a file's differ is what decides whether the pair is
        // a state or a contradiction. A directory's are one number by the format's own rule,
        // so a written length short of it is a deviation there, and the directory is read to
        // its length. The two are compared as the entry records them, since the bounds above
        // narrow one of the pair alone.
        let (valid, length) = (stream.valid_data_length, stream.data_length);
        if valid > length {
            deviations.record(
                at,
                ReadError::ValidLengthPastEnd {
                    valid,
                    declared: length,
                },
            )?;
        } else if valid < length && is_dir {
            deviations.record(
                at,
                ReadError::DirectoryValidLength {
                    index,
                    valid,
                    declared: length,
                },
            )?;
        } else if valid < length {
            deviations.record(
                at,
                ReadError::ValidLengthTrails {
                    valid,
                    declared: length,
                },
            )?;
        }
        let valid = if is_dir {
            declared
        } else {
            valid.min(declared)
        };

        Ok(Node {
            storage,
            attributes: file.attributes,
            data_length: declared,
            valid_data_length: valid,
            times: Some(times_of(file, &self.clock)),
            entry_at: Some(place),
        })
    }

    /// The first cluster of `storage`, where the volume has no such cluster.
    fn unplaced(&self, storage: Storage) -> Option<u32> {
        storage
            .first_cluster()
            .filter(|&cluster| self.layout.cluster_start_sector(cluster).is_none())
    }

    /// `declared` held to every bound the format puts on a stream's length, with each one it
    /// passes reported and the length narrowed to it.
    ///
    /// Two bounds, and the second applies to directories alone.
    ///
    /// The heap is the first. exFAT has no holes — a stream's bytes are its allocation — so a
    /// length past the whole cluster heap is a length no volume could hold. Without it a
    /// 64-bit field is an unbounded source of the zeros an unwritten tail reads as: set
    /// `ValidDataLength` to zero and no cluster is ever touched, so the read is answered
    /// entirely out of the number.
    ///
    /// The format's directory cap is the second, and it is the bound that keeps reading a
    /// directory a cost the format decides. Every slot the length covers is read, and neither
    /// the entry cap nor the cycle check reaches it — a directory that produces no entries
    /// never reaches the first, and a declared consecutive run has no chain to repeat.
    ///
    /// Neither refuses a volume any conformant implementation writes: the whole heap is the
    /// most anything in it could occupy, and the writer here holds every directory to the same
    /// cap.
    fn bound_length(
        &self,
        declared: u64,
        is_dir: bool,
        index: u32,
        deviations: &mut OnDeviation<'_>,
    ) -> Result<u64, ReadError> {
        let at = Location::at_entry(index);
        let mut declared = declared;
        let heap = self.layout.heap_bytes();
        if declared > heap {
            deviations.record(
                at,
                ReadError::StreamPastHeap {
                    declared,
                    limit: heap,
                },
            )?;
            declared = heap;
        }
        if is_dir {
            if declared > MAX_DIRECTORY_BYTES {
                deviations.record(
                    at,
                    ReadError::DirectoryTooLong {
                        index,
                        declared,
                        limit: MAX_DIRECTORY_BYTES,
                    },
                )?;
                declared = MAX_DIRECTORY_BYTES;
            }
            // A directory's length is the entire size of its allocation, which makes it whole
            // clusters on every conformant volume. It is enumerated by the clusters it covers
            // either way, so a length that is not one is neither honoured nor meaningful.
            let bytes_per_cluster = self.layout.bytes_per_cluster;
            if !declared.is_multiple_of(u64::from(bytes_per_cluster)) {
                deviations.record(
                    at,
                    ReadError::DirectoryLengthNotClusters {
                        index,
                        declared,
                        bytes_per_cluster,
                    },
                )?;
            }
        }
        Ok(declared)
    }

    /// Judge the three times a file entry records, each against the range the encoding
    /// defines for its fields.
    ///
    /// A read hands back the instant the arithmetic reaches, which is what every driver does
    /// and what [`DosTimestamp::decode`](crate::DosTimestamp::decode) documents deferring.
    /// This is the site it defers to: month zero, day 31 of February, a twenty-fifth hour and
    /// a hundredths byte past 199 are each a field no encoder produces and an image may carry.
    /// A field wholly zero is one never set, and is remarked on as that.
    ///
    /// The access time has no hundredths byte, which is the whole of what "granular to two
    /// seconds" means for it, so zero is what is judged beside it.
    fn check_times(
        &self,
        file: &FileEntry,
        index: u32,
        deviations: &mut OnDeviation<'_>,
    ) -> Result<(), ReadError> {
        let at = Location::at_entry(index);
        for (field, packed, tenth) in [
            ("creation time", file.create, file.create_tenth),
            ("modification time", file.modify, file.modify_tenth),
            ("access time", file.access, 0),
        ] {
            if packed == 0 && tenth == 0 {
                deviations.record(at, ReadError::UnsetTimestamp { index, field })?;
            } else if !unpack_timestamp(packed, tenth).is_well_formed() {
                deviations.record(at, ReadError::MalformedTimestamp { index, field })?;
            }
        }
        Ok(())
    }

    /// The node at `path`, resolved from the root.
    ///
    /// Names are compared the way every driver reading this volume compares them: through the
    /// volume's own up-case table. So a lookup for `readme.txt` finds a `README.TXT` the volume
    /// holds, and finds it by the same rule that made the pair unwritable in one directory.
    ///
    /// A `..` component ascends to the directory the resolution descended from, staying at the
    /// root where there is nothing to ascend to — so nothing outside the volume can be named.
    /// It is an ascent and not a lookup, this format storing no entry of that name in any
    /// directory.
    ///
    /// Each directory is read only as far as the name it resolves and nothing is gathered, so
    /// [`Limits::max_walk_entries`] does not govern a lookup, and an entry set past the name
    /// is not read. A name found only through the up-case table reads on to the directory's
    /// end, since an exact match further on would be the one returned.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] where no such path exists, [`ReadError::NotADirectory`] where
    /// one traverses through something that is not a directory, and the errors of reading
    /// each directory as far as the name, which are [`read_dir`](Self::read_dir)'s.
    pub fn lookup(&mut self, path: &[u8]) -> Result<Node, ReadError> {
        crate::resolve::drive(self, path, true)
    }

    /// `name` as the volume's own table folds it, which is the form two names are one name in.
    ///
    /// A name that is not UTF-8 has no UTF-16 form, and so folds to nothing rather than to a
    /// replacement character that would collide with every other such name.
    fn fold_name(&self, name: &[u8]) -> Vec<u16> {
        match core::str::from_utf8(name) {
            Ok(text) => self.upcase.fold(&text.encode_utf16().collect::<Vec<_>>()),
            Err(_) => Vec::new(),
        }
    }

    /// [`fold_name`](Self::fold_name), as bytes.
    fn fold_key(&self, name: &[u8]) -> Vec<u8> {
        self.fold_name(name)
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    // -- file contents ------------------------------------------------------------------

    /// Fill `buf` from `offset` in a regular file, returning how many bytes were placed.
    ///
    /// A short fill means the file ends there. A node that is not a regular file holds no bytes
    /// and yields none: a directory's storage is its entries, and handing those back as file
    /// contents would be a directory entry read as data.
    ///
    /// Bytes past the stream's written length read as zeros. That region is allocated and was
    /// never written, so what is on the medium there is whatever it last held — and handing
    /// that back would leak it. Every driver answers the same way, and the discrepancy that
    /// creates the region is reported when the entry is read.
    ///
    /// A file whose allocation does not hold the length its entry records is refused under
    /// [`ReadPolicy::Strict`]. Under [`ReadPolicy::Lenient`] the bytes the volume does hold
    /// come back in their places and the rest as zeros, to the length the entry records, and
    /// the fault is one of the [`passed_deviations`](crate::FsTree::passed_deviations).
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants where the stream cannot be followed or the source ends before a
    /// sector of it, under a strict policy, and [`ReadError::Io`] where the source fails.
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
        if node.is_dir() {
            return Ok(0);
        }
        let size = node.data_length;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let want = buf
            .len()
            .min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        self.hold_entry(node, offset..offset + want as u64)?;
        let mut done = 0usize;
        while done < want {
            let at = offset + done as u64;
            if at >= node.valid_data_length {
                // The tail nothing wrote. Zeroed rather than read, and in one step rather than
                // cluster by cluster: what is there is not the file's.
                buf[done..want].fill(0);
                return Ok(want);
            }
            let take = (want - done)
                .min(usize::try_from(node.valid_data_length - at).unwrap_or(usize::MAX));
            let index = at / bytes_per_cluster;
            let within = (at % bytes_per_cluster) as usize;
            let start = node.storage.first_cluster().unwrap_or(0);
            let (cluster, fault) = match self.stream_cluster(node.storage, index) {
                Ok(Some(cluster)) => (self.layout.cluster_start_sector(cluster), None),
                // The allocation ran out with bytes still to come, which is the length and the
                // allocation disagreeing.
                Ok(None) => (
                    None,
                    Some(ReadError::StreamTooShort {
                        start,
                        declared: size,
                        held: index * bytes_per_cluster,
                    }),
                ),
                Err(e @ ReadError::Io { .. }) => return Err(e),
                Err(fault) => (None, Some(fault)),
            };
            let Some(first) = cluster else {
                // Nothing past the allocation's end or a fault in it is reachable, so the rest
                // of the file is what the volume does not hold.
                self.hold_links(node.storage, at, (want - done) as u64)?;
                self.pass_contents(
                    node,
                    fault.unwrap_or(ReadError::ClusterOutOfRange { cluster: start }),
                )?;
                buf[done..want].fill(0);
                return Ok(want);
            };
            // The sectors of the cluster this read covers, and no others: a cluster may be
            // thirty-two mebibytes, and a caller reading one through a smaller buffer would
            // otherwise read all of it once per call.
            let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
            let take = take.min(usize::try_from(bytes_per_cluster).unwrap_or(usize::MAX) - within);
            self.hold_links(node.storage, at, take as u64)?;
            let skip = (within as u64 % bytes_per_sector) as usize;
            let sectors = ((skip + take) as u64).div_ceil(bytes_per_sector);
            let (bytes, short) =
                self.read_held(first + within as u64 / bytes_per_sector, sectors)?;
            if let Some(short) = short {
                self.pass_contents(node, short)?;
            }
            // What the file is given of them: the bytes the source holds from `skip` on.
            let given = bytes.len().saturating_sub(skip).min(take) as u64;
            self.passed.hold_content(
                self.policy,
                &self.listed,
                first * bytes_per_sector + within as u64,
                given,
                at,
            )?;
            crate::io::fill_from(&mut buf[done..done + take], &bytes, skip);
            done += take;
        }
        Ok(done)
    }

    /// [`pass`](Self::pass), for a fault in the contents of `file`.
    ///
    /// Every fault is passed, so each read of a file that meets one counts in the account. A
    /// later fault in the file the last one was met in is passed as that first one met again,
    /// which the account holds once: the file's first fault stands for the rest of its read.
    fn pass_contents(&mut self, file: &Node, fault: ReadError) -> Result<(), ReadError> {
        let fault = match self.faulted_file.as_deref() {
            Some((last, first))
                if last == file && !self.policy.is_fatal(fault.anomaly().severity) =>
            {
                first.clone()
            }
            _ => fault,
        };
        self.pass(fault.clone())?;
        self.faulted_file = Some(Box::new((*file, fault)));
        Ok(())
    }

    /// A file's length as a whole-file read sees it: the length its entry records, held to
    /// [`Limits::max_file_bytes`].
    ///
    /// Every whole-file form goes through this, so the cap governs what a read hands back and
    /// what a stream into a caller's writer produces alike. Nothing accumulates in the second
    /// of those, which is exactly why it needs the cap named here: what it *writes* follows
    /// the length the image declares, and an unwritten tail reads as zeros without a cluster
    /// being touched.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the length exceeds the cap.
    fn whole_file_len(&self, node: &Node) -> Result<u64, ReadError> {
        if node.data_length > self.limits.max_file_bytes {
            return Err(ReadError::FileTooLarge {
                size: node.data_length,
                limit: self.limits.max_file_bytes,
            });
        }
        Ok(node.data_length)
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
        if node.is_dir() {
            return Ok(0);
        }
        let size = self.whole_file_len(node)?;
        let window = self.layout.bytes_per_cluster as usize;
        self.passed.begin_content();
        crate::io::stream(size, window, out, |at, buf| {
            self.fill_content(node, at, buf)
        })
    }

    /// A file's whole contents.
    ///
    /// The buffer grows as bytes arrive rather than being sized from the length field up front,
    /// so under [`ReadPolicy::Strict`] a length the allocation does not hold costs nothing
    /// beyond the bytes it does. A written length short of the length, and any fault a
    /// [`ReadPolicy::Lenient`] read goes past, read as zeros to the length the entry records,
    /// which [`Limits::max_file_bytes`] bounds.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where the length exceeds [`Limits::max_file_bytes`], and the
    /// errors of [`read_data_to`](Self::read_data_to).
    pub fn read_data(&mut self, node: &Node) -> Result<Vec<u8>, ReadError> {
        let mut out = Vec::new();
        self.read_data_to(node, &mut out)?;
        Ok(out)
    }

    // -- walking ------------------------------------------------------------------------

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

    /// Walk the whole tree, handing each [`WalkEntry`] to `visit` as it is reached rather than
    /// gathering them all first.
    ///
    /// `visit` receives the reader itself, so it may read each entry's contents as it goes. The
    /// error type is the consumer's, and the walk's own [`ReadError`]s convert into it, so a
    /// consumer's failure and the volume's each reach the caller as themselves.
    ///
    /// What the walk holds is the frontier — the names reached and not yet visited — rather
    /// than the tree, so a tree far larger than memory is walked without accumulating it.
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
        visit: impl FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    ) -> Result<(), E> {
        self.walk_dirs = Some(ClusterSet::new(self.layout.cluster_count));
        self.walk_clusters = 0;
        let walked = crate::walk::drive(self, part, visit);
        self.walk_dirs = None;
        walked
    }

    /// The entries of `node`, at `path`, read as one of the walk's directories: each cluster it reads
    /// joins the walk's own, which is the reader's between reads and lent for this one.
    fn walk_dir(&mut self, node: &Node, path: &[u8]) -> Result<Vec<Entry>, ReadError> {
        let mut read = self.walk_dirs.take();
        let entries = self.holding(|reader, deviations| {
            reader.parse_dir(node, Some(path), deviations, read.as_mut())
        });
        self.walk_dirs = read;
        let entries = entries?;
        let lengths = entries.iter().map(|entry| entry.node.data_length);
        let (clusters, past) = self.streams_past_heap(self.walk_clusters, lengths);
        self.walk_clusters = clusters;
        if let Some(past) = past {
            self.pass(past)?;
        }
        Ok(entries)
    }

    /// `reached` and the clusters streams of `lengths` bytes need, and the deviation that sum
    /// is where it first passes the heap's clusters.
    fn streams_past_heap(
        &self,
        reached: u64,
        lengths: impl Iterator<Item = u64>,
    ) -> (u64, Option<ReadError>) {
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster).max(1);
        let limit = self.layout.cluster_count;
        let clusters = lengths.fold(reached, |sum, length| {
            sum.saturating_add(length.div_ceil(bytes_per_cluster))
        });
        let passed = reached <= u64::from(limit) && clusters > u64::from(limit);
        (
            clusters,
            passed.then_some(ReadError::StreamsPastHeap { clusters, limit }),
        )
    }

    /// The child entries of `node` in reverse name order, so a stack pops them in order.
    fn walk_children(
        &mut self,
        node: &Node,
        prefix: &Rc<[u8]>,
    ) -> Result<Vec<crate::walk::Unjoined<Node>>, ReadError> {
        let mut entries = self.walk_dir(node, prefix)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut children = Vec::new();
        for e in entries.into_iter().rev() {
            let child = crate::walk::Unjoined::below(prefix, e.name, e.node)
                .map_err(|_| ReadError::PathTooLong { limit: MAX_PATH })?;
            children.push(child);
        }
        Ok(children)
    }

    /// The most names the volume's own storage could hold, which bounds a walk regardless of
    /// what a caller asked for.
    ///
    /// Every name spends at least three 32-byte slots — a file entry, a stream extension, and a
    /// name entry — and every slot is in a cluster, so the heap's slot count over three is a
    /// hard ceiling that a well-formed tree can never reach.
    fn max_names(&self) -> usize {
        let slots = u64::from(self.layout.cluster_count) * u64::from(self.layout.bytes_per_cluster)
            / DIR_ENTRY_SIZE as u64;
        usize::try_from(slots / 3).unwrap_or(usize::MAX)
    }

    // -- scanning -----------------------------------------------------------------------

    /// Check the whole volume, collecting every deviation rather than stopping at the first.
    ///
    /// This is the lenient reading made explicit: both boot regions, the allocation table's
    /// reserved entries, every directory entry set, every name's hash, and every cluster the
    /// tree occupies held against the allocation bitmap in both directions — a cluster in use
    /// and reached by nothing, and a cluster reached and marked free.
    ///
    /// The report is capped by [`Limits::max_findings`], and reaching the cap is itself
    /// recorded: an absence of findings from a scan that stopped looking is not a verdict.
    ///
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
        findings.extend_from(&self.open_anomalies);
        self.scan_table_head(&mut findings);
        let reached = self.scan_tree(&mut findings);
        // A scan its source failed did not look at what the failed reads held, so it cannot
        // say what nothing reaches, as a walk cut short cannot.
        if let Some(reached) = reached
            && !findings.met_source_failure()
        {
            self.scan_allocation(&mut findings, &reached);
        }
        findings.into_report(self.layout.bytes_per_sector)
    }

    /// The allocation table's two reserved entries, which the format fixes.
    fn scan_table_head(&mut self, findings: &mut Findings<Anomaly>) {
        for (index, expected) in [(0u32, FAT_ENTRY_MEDIA), (1, FAT_ENTRY_RESERVED)] {
            let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
            let offset = u64::from(index) * 4;
            let sector = u64::from(self.layout.fat_offset) + offset / bytes_per_sector;
            let within = (offset % bytes_per_sector) as usize;
            let found = match self.read_sectors(sector, 1) {
                Ok(buf) if within + 4 <= buf.len() => get_u32(&buf, within),
                Ok(_) => continue,
                // The root's chain is followed through the same table, so a source ending
                // before it was reported at open.
                Err(e) => {
                    if self.root_chain_fault.as_deref() != Some(&e) {
                        findings.push(e.anomaly());
                    }
                    return;
                }
            };
            if found != expected {
                findings.push(
                    ReadError::BadReservedEntry {
                        index,
                        found,
                        expected,
                    }
                    .anomaly(),
                );
            }
        }
    }

    /// Walk the tree, collecting every deviation and the clusters it occupies.
    ///
    /// Each name is reported by its [label](crate::walk::label), so a tree of any depth is
    /// read whole.
    ///
    /// `None` where the walk did not finish. What it did not reach is not evidence of anything,
    /// and an allocation comparison over a partial traversal reads as a fact and is not one.
    fn scan_tree(&mut self, findings: &mut Findings<Anomaly>) -> Option<ClusterSet> {
        let mut reached = ClusterSet::new(self.layout.cluster_count);
        // The three the format itself allocates. They are not in the tree and they are in the
        // bitmap, so a comparison that did not claim them would call every one of their
        // clusters lost.
        //
        // The open followed the up-case table's chain and the root's, and reported a fault it
        // met in either, so a claim that meets it again has nothing to add.
        let residents = [
            (self.bitmap.first_cluster, self.bitmap.bytes, false),
            (
                self.layout.upcase_cluster,
                self.layout.upcase_bytes,
                !self.upcase_read,
            ),
            (
                self.layout.first_cluster_of_root,
                self.root_bytes,
                self.root_chain_fault.is_some(),
            ),
        ];
        for (first, bytes, told) in residents {
            self.claim_stream(
                Storage::Chain(first),
                bytes,
                &[],
                told,
                &mut reached,
                findings,
            );
        }

        let mut visited = ClusterSet::new(self.layout.cluster_count);
        visited.insert(self.layout.first_cluster_of_root);
        // The clusters read as directory storage, each read once however many directories
        // reach it.
        let mut read = ClusterSet::new(self.layout.cluster_count);
        let mut queue = vec![crate::walk::Unjoined::root(self.root())];
        let mut names = 0usize;
        // The clusters the lengths of the streams reached so far come to.
        let mut recorded = 0u64;
        let cap = self.limits.max_walk_entries.min(self.max_names());

        while let Some(pending) = queue.pop() {
            let (label, node) = pending.into_joined();
            if findings.is_full() {
                return None;
            }
            // A stream beginning at a cluster the heap lacks was reported where its entry was
            // read.
            let told = self.unplaced(node.storage).is_some();
            if node.is_dir() {
                // The root's clusters were claimed above with the other residents, and what ends
                // it was reported as the open met it; every other directory's are its own.
                let claim = if label.is_empty() {
                    Claim::Ended(self.root_read_fault.as_deref().cloned())
                } else {
                    self.claim_stream(
                        node.storage,
                        node.data_length,
                        &label,
                        told,
                        &mut reached,
                        findings,
                    )
                };
                let mut allocations = Vec::new();
                let mut deviations = OnDeviation::Collect {
                    findings,
                    allocations: &mut allocations,
                    claim,
                };
                let parsed = self.parse_dir(&node, None, &mut deviations, Some(&mut read));
                // What the directory's benign entries allocate is the directory's to account
                // for, whether or not the rest of it parsed.
                for allocation in allocations {
                    let mut owner = label.clone();
                    owner.extend_from_slice(
                        format!(" (the allocation of entry {})", allocation.index).as_bytes(),
                    );
                    self.claim_stream(
                        allocation.storage,
                        allocation.bytes,
                        &owner,
                        false,
                        &mut reached,
                        findings,
                    );
                }
                let entries = match parsed {
                    Ok(entries) => entries,
                    Err(e @ ReadError::WalkTooLarge { .. }) => {
                        findings.push(e.anomaly());
                        return None;
                    }
                    Err(e) => {
                        findings.push(e.anomaly());
                        continue;
                    }
                };
                let lengths = entries.iter().map(|entry| entry.node.data_length);
                let (clusters, past) = self.streams_past_heap(recorded, lengths);
                recorded = clusters;
                if let Some(past) = past {
                    findings.push(past.anomaly());
                }
                let prefix: Rc<[u8]> = Rc::from(label.as_slice());
                for entry in entries {
                    names += 1;
                    if names > cap {
                        findings.push(ReadError::WalkTooLarge { limit: cap }.anomaly());
                        return None;
                    }
                    let descend = match entry.node.storage {
                        Storage::None => false,
                        Storage::Contiguous(first) | Storage::Chain(first) => {
                            let again = entry.node.is_dir() && !visited.insert(first);
                            if again {
                                // What a strict walk refuses the volume for, named here as
                                // that walk names it.
                                findings.push(
                                    ReadError::RepeatedDirectory { cluster: first }.anomaly(),
                                );
                            }
                            !again
                        }
                    };
                    if descend {
                        queue.push(crate::walk::Unjoined::labelled(
                            &prefix, entry.name, entry.node,
                        ));
                    }
                }
            } else {
                self.claim_stream(
                    node.storage,
                    node.data_length,
                    &label,
                    told,
                    &mut reached,
                    findings,
                );
            }
        }
        Some(reached)
    }

    /// Claim every cluster one stream occupies, reporting a cluster two streams both claim and
    /// one the bitmap says is free.
    ///
    /// A chained stream's table is held to its length besides. A chain running on past the
    /// length is reported, and the clusters past it are claimed as well, so one another stream
    /// also claims is named as cross-linked and none of them reads as lost.
    ///
    /// `told` is that a fault in the storage itself is one already reported, so the clusters are
    /// claimed as far as it and it is not reported again. What comes back is what the claim came
    /// to.
    fn claim_stream(
        &mut self,
        storage: Storage,
        bytes: u64,
        path: &[u8],
        told: bool,
        reached: &mut ClusterSet,
        findings: &mut Findings<Anomaly>,
    ) -> Claim {
        let Some(start) = storage.first_cluster() else {
            return Claim::Whole;
        };
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let clusters = bytes.div_ceil(bytes_per_cluster.max(1));
        // The clusters this stream has claimed, which is what tells its own chain looping from
        // two streams sharing storage. A declared consecutive run is arithmetic and holds each
        // of its clusters once, so only a chain keeps one.
        let mut own = matches!(storage, Storage::Chain(_))
            .then(|| ClusterSet::new(self.layout.cluster_count));
        let mut last = None;
        for index in 0..clusters {
            // A chain is followed a link at a time from the cluster just claimed, so a chain
            // returning to one is met by the claim below, which says whose cluster it was.
            let cluster = match (storage, last) {
                (Storage::Chain(_), Some(previous)) => self.next_cluster(previous),
                _ => self.stream_cluster(storage, index),
            };
            let cluster = match cluster {
                Ok(Some(cluster)) => Ok(cluster),
                Ok(None) => Err(ReadError::StreamTooShort {
                    start,
                    declared: bytes,
                    held: index * bytes_per_cluster,
                }),
                Err(e) => Err(e),
            };
            let cluster = match cluster {
                Ok(cluster) => cluster,
                Err(e) => {
                    if !told {
                        findings.push(named(e.anomaly(), path));
                    }
                    return Claim::Ended(Some(e));
                }
            };
            if !self.claim_cluster(cluster, start, path, &mut own, reached, findings) {
                return Claim::Ended(None);
            }
            last = Some(cluster);
        }

        // Where the length ends, the table ends the chain. A `NoFatChain` stream has no chain
        // in the table to end, and its run is exactly its length.
        let (Storage::Chain(_), Some(mut cluster), false) = (storage, last, told) else {
            return Claim::Whole;
        };
        let mut held = clusters;
        loop {
            let next = match self.next_cluster(cluster) {
                Ok(Some(next)) => next,
                Ok(None) => break,
                Err(e) => {
                    findings.push(named(e.anomaly(), path));
                    break;
                }
            };
            held += 1;
            // A chain longer than the volume has clusters repeats one, which the claim below
            // names; this bounds the walk if the report is too full to hold that.
            if held > u64::from(self.layout.cluster_count) {
                break;
            }
            if !self.claim_cluster(next, start, path, &mut own, reached, findings) {
                break;
            }
            cluster = next;
        }
        if held > clusters {
            findings.push(named(
                ReadError::ChainPastLength {
                    start,
                    declared: bytes,
                    held: held.saturating_mul(bytes_per_cluster),
                }
                .anomaly(),
                path,
            ));
        }
        Claim::Whole
    }

    /// Claim one cluster of the stream beginning at `start`, answering whether to go on: a
    /// cluster already claimed, a source that fails under the bitmap, and a report that is full
    /// each stop the stream's claim.
    fn claim_cluster(
        &mut self,
        cluster: u32,
        start: u32,
        path: &[u8],
        own: &mut Option<ClusterSet>,
        reached: &mut ClusterSet,
        findings: &mut Findings<Anomaly>,
    ) -> bool {
        if !reached.insert(cluster) {
            // Whose claim is repeated decides what the finding says: a cluster this
            // stream already stepped through is its own chain looping onto itself, and
            // one another stream claimed is two streams sharing storage. Blaming
            // "another stream" for a loop would send a reader hunting for a second file
            // that does not exist.
            let mut anomaly = ReadError::CrossLinkedCluster { cluster }.anomaly();
            if own.as_ref().is_some_and(|own| own.contains(cluster)) {
                anomaly.detail = format!(
                    "the chain from cluster {start} returns to cluster {cluster}, and a \
                     chain that loops never ends"
                );
            }
            findings.push(named(anomaly, path));
            return false;
        }
        if let Some(own) = own {
            own.insert(cluster);
        }
        match self.is_allocated(cluster) {
            Ok(Some(true) | None) => {}
            Ok(Some(false)) => findings.push(ReadError::ClusterNotAllocated { cluster }.anomaly()),
            Err(e @ ReadError::Io { .. }) => {
                findings.push(e.anomaly());
                return false;
            }
            // The bitmap ends before this cluster's bit, at a fault in its chain or at the
            // source's end. The chain's is reported where the bitmap was claimed and the
            // source's where the whole bitmap is read, each once, so here it is a bitmap that
            // says nothing of the cluster.
            Err(_) => {}
        }
        !findings.is_full()
    }

    /// Count what the allocation bitmap says of every cluster: in use, and in use with no chain
    /// in `reached` holding it. Without `reached`, nothing is counted lost.
    ///
    /// The bitmap is read a run of clusters at a time and a word of it at a time, so a volume
    /// costs its bitmap's length and the clusters in use rather than a question per cluster.
    fn census(&mut self, reached: Option<&ClusterSet>) -> Result<Census, ReadError> {
        /// The most of the bitmap held at once.
        const WINDOW: u64 = 1 << 20;
        let mut census = Census {
            in_use: 0,
            lost: 0,
            first_lost: None,
        };
        let bytes_per_cluster = u64::from(self.layout.bytes_per_cluster);
        let bytes_per_sector = u64::from(self.layout.bytes_per_sector);
        let total = self.bitmap_bytes();
        // A window is whole clusters, or a part of one that ends at the cluster's end, so each
        // is sectors that lie together.
        let window = WINDOW.max(bytes_per_sector).min(bytes_per_cluster);
        let mut at = 0u64;
        while at < total {
            let holding = self.bitmap_cluster(at / bytes_per_cluster)?;
            let Some(first) = self.layout.cluster_start_sector(holding) else {
                return Err(ReadError::ClusterOutOfRange { cluster: holding });
            };
            let bytes = self.read_sectors(
                first + at % bytes_per_cluster / bytes_per_sector,
                window / bytes_per_sector,
            )?;
            let held = usize::try_from(total - at).unwrap_or(usize::MAX);
            let held = &bytes[..bytes.len().min(held)];
            for (n, word) in held.chunks(8).enumerate() {
                let mut padded = [0u8; 8];
                padded[..word.len()].copy_from_slice(word);
                let mut bits = u64::from_le_bytes(padded);
                while bits != 0 {
                    let index = (at + n as u64 * 8) * 8 + u64::from(bits.trailing_zeros());
                    bits &= bits - 1;
                    // The last byte may hold bits for clusters the volume does not have.
                    if index >= u64::from(self.layout.cluster_count) {
                        break;
                    }
                    let cluster = FIRST_CLUSTER + index as u32;
                    census.in_use += 1;
                    if reached.is_some_and(|reached| !reached.contains(cluster)) {
                        census.lost += 1;
                        census.first_lost.get_or_insert(cluster);
                    }
                }
            }
            at += held.len() as u64;
        }
        Ok(census)
    }

    /// Hold the allocation bitmap against what the walk reached, and how full the volume says
    /// it is against how full it is.
    fn scan_allocation(&mut self, findings: &mut Findings<Anomaly>, reached: &ClusterSet) {
        let Census {
            in_use,
            lost,
            first_lost,
        } = match self.census(Some(reached)) {
            Ok(census) => census,
            Err(e) => {
                // A fault in the bitmap's own chain was reported where its clusters were
                // claimed.
                let told = self
                    .bitmap_chain
                    .as_ref()
                    .is_some_and(|chain| chain.fault.as_ref() == Some(&e));
                if !told {
                    findings.push(e.anomaly());
                }
                return;
            }
        };
        if let Some(first) = first_lost {
            findings.push(ReadError::LostClusters { count: lost, first }.anomaly());
        }

        // How full the volume says it is, against how full it is. Two remarks rather than one,
        // because a value the field cannot hold and a value that is merely out of date are
        // different things to be told: the field is a percentage or `0xFF` for "not known",
        // and it sits outside the boot region's checksum precisely so a driver can keep it
        // current — so a stale value is a number nobody was obliged to update, and a value
        // between 100 and 255 is a byte that was never a percentage. A bitmap that leaves
        // clusters out says nothing of the second.
        let stated = self.boot.percent_in_use;
        let actual = percent_in_use(
            u32::try_from(in_use).unwrap_or(u32::MAX),
            self.layout.cluster_count,
        );
        if stated > PERCENT_IN_USE_MAX && stated != PERCENT_IN_USE_UNKNOWN {
            findings.push(ReadError::PercentInUseOutOfRange { stated }.anomaly());
        } else if self.bitmap_is_whole() && stated != actual && stated != PERCENT_IN_USE_UNKNOWN {
            findings.push(
                ReadError::PercentInUseStale {
                    stated,
                    in_use,
                    clusters: self.layout.cluster_count,
                    actual,
                }
                .anomaly(),
            );
        }
    }
}

/// The exFAT family's half of the shared path resolution: a directory listing to find a name
/// in, folded through the volume's own up-case table.
///
/// The link half of the trait is defaulted, because the format has none.
impl<R: Read + Seek> crate::resolve::Resolve for Reader<R> {
    /// The node itself, for the reason the walk's frontier holds one: an exFAT [`Node`] is a
    /// few fixed-size fields, so a locator would cost as much as the node.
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
        let at = dir.storage.first_cluster().unwrap_or(0);
        if self.held_names.of(at, dir).is_none() {
            let mut names = Names::new();
            self.holding(|reader, deviations| {
                reader.parse_entries(dir, None, deviations, None, |reader, e, _| {
                    let folded = (FOLDED, reader.fold_key(&e.name));
                    Ok(if names.add(e.name, e.node, [folded]) {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    })
                })
            })?;
            self.held_names.hold(at, *dir, names);
        }
        let keys = [(AS_STORED, name.to_vec()), (FOLDED, self.fold_key(name))];
        let Some(names) = self.held_names.of(at, dir) else {
            return self.find_stored(dir, name);
        };
        let found = names.find(&keys);
        if let Some((AS_STORED, name, node)) = found {
            return Ok(Some((name, node)));
        }
        if !names.is_whole() {
            return self.find_stored(dir, name);
        }
        // Any other answer is what the up-case table makes of the names, as in a lookup.
        self.hold_folding()?;
        Ok(found.map(|(_, name, node)| (name, node)))
    }

    /// The entry of `dir` that answers to `name`, by the name it stores and its node.
    fn find_stored(
        &mut self,
        dir: &Node,
        name: &[u8],
    ) -> Result<Option<(Vec<u8>, Node)>, ReadError> {
        // One pass answers both questions: an exact match wins outright, and the first
        // up-case-folded match is remembered in case none is exact. The needle folds
        // once; each entry folds at most once, and only until a folded candidate is in
        // hand — where two passes folded every name of the directory per lookup.
        //
        // The directory is streamed, as ext's is, and nothing is gathered: an exact match
        // ends the read where it is, so neither the walk's cap nor an entry past the match
        // can fail a lookup that found its name. A folded match reads on to the end, in case
        // an exact one follows.
        let folded = self.fold_name(name);
        let mut exact = None;
        let mut fallback = None;
        self.holding(|reader, deviations| {
            reader.parse_entries(dir, None, deviations, None, |reader, e, _| {
                if e.name == name {
                    exact = Some((e.name, e.node));
                    return Ok(ControlFlow::Break(()));
                }
                if fallback.is_none() && reader.fold_name(&e.name) == folded {
                    fallback = Some((e.name, e.node));
                }
                Ok(ControlFlow::Continue(()))
            })
        })?;
        // Any other answer is what the up-case table makes of the names.
        if exact.is_none() {
            self.hold_folding()?;
        }
        Ok(exact.or(fallback))
    }
}

/// The kind of spelling an entry answers to beside its name as stored: its name as the volume
/// folds it.
const FOLDED: u8 = 1;

/// The exFAT family's half of the shared walk: a resolved entry on the frontier, a first
/// cluster as the cycle key, and a directory listing as the children.
impl<R: Read + Seek> crate::walk::Walk for Reader<R> {
    /// A whole node. Like FAT and unlike ext, there is nothing to re-read at the pop: an
    /// exFAT [`Node`] is a few fixed-size fields, so a locator would cost as much as the node.
    type Keep = Node;
    type Entry = WalkEntry;
    /// The directory's first cluster.
    type Key = u32;
    type Error = ReadError;

    fn cap(&mut self) -> usize {
        self.limits.max_walk_entries.min(self.max_names())
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, ReadError> {
        let root = self.root();
        let occupied = root.storage.first_cluster().into_iter().collect();
        Ok((self.walk_children(&root, &Rc::from(&[][..]))?, occupied))
    }

    /// A name's node is read with its listing, so it always leads somewhere.
    fn resolve(
        &mut self,
        pending: crate::walk::Unjoined<Node>,
    ) -> Result<Option<WalkEntry>, ReadError> {
        let (path, node) = pending.into_joined();
        Ok(Some(WalkEntry { path, node }))
    }

    fn descend_key(&self, entry: &WalkEntry) -> Option<u32> {
        entry
            .node
            .is_dir()
            .then(|| entry.node.storage.first_cluster())?
    }

    fn children(
        &mut self,
        entry: &WalkEntry,
    ) -> Result<Vec<crate::walk::Unjoined<Node>>, ReadError> {
        self.walk_children(&entry.node, &Rc::from(entry.path.as_slice()))
    }

    fn repeated(&mut self, entry: &WalkEntry) -> Result<(), ReadError> {
        let Some(cluster) = entry.node.storage.first_cluster() else {
            return Ok(());
        };
        self.pass(ReadError::RepeatedDirectory { cluster })
    }

    /// The listing has judged it already: a name listed twice is two names equal once their
    /// case is folded, or two that read as one text, and [`parse_dir`](Reader::parse_dir) holds
    /// every pair of a directory to both under the reader's policy, so one reaching the walk is
    /// one a lenient read passed.
    fn repeated_name(&mut self, _: &crate::walk::Unjoined<Node>) -> Result<(), ReadError> {
        Ok(())
    }

    fn too_large(limit: usize) -> ReadError {
        ReadError::WalkTooLarge { limit }
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        Some(&mut self.passed)
    }
}

impl<R: Read + Seek> FsTree for Reader<R> {
    type Node = Node;

    fn family(&self) -> Family {
        Family::ExFat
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
        // empty path is what lets a sink apply the root's own metadata without a second way of
        // asking for it — even though on this family there is none to apply, which the stat
        // says by naming everything it filled in.
        let root = self.root();
        visit(self, TreeEntry::new(Vec::new(), NodeKind::Directory, root))?;

        let part = self.part.clone();
        let outcome = self.walk_within::<WalkFail<E>>(part.as_ref(), |reader, entry| {
            let kind = node_kind(&entry.node);
            // No `shared`: the format has no second name for a node, so two paths are always
            // two nodes.
            visit(reader, TreeEntry::new(entry.path, kind, entry.node)).map_err(WalkFail::Visitor)
        });
        match outcome {
            Ok(()) => Ok(()),
            Err(WalkFail::Read(e)) => Err(E::from(TreeError::from(e))),
            // Nothing above produces one: an exFAT node is a directory or a file, and both are
            // kinds the shared frame has. The arm is here because the failure is the shared
            // surface's rather than this family's.
            Err(WalkFail::Tree(e)) => Err(E::from(e)),
            Err(WalkFail::Visitor(e)) => Err(e),
        }
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    fn stat(&mut self, node: &Node, synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        // An exFAT volume's whole record of a node is a read-only bit and two times, which is
        // FAT's too — so what a read of one invents has a single home, beside the one that
        // says what a write of one loses.
        Ok(Attributes::from_read_only_bit(
            synthesis,
            node.is_dir(),
            node.attributes.contains(FileAttributes::READ_ONLY),
            node.times
                .map(|t| (Some(t.access), t.modify, Some(t.create))),
        )
        .with_doubts(node.times.map_or([None; 3], |t| {
            [t.access_doubt, t.modify_doubt, t.create_doubt]
        })))
    }

    fn read_bytes(&mut self, node: &Node, offset: u64, buf: &mut [u8]) -> Result<usize, TreeError> {
        Ok(Reader::read_into(self, node, offset, buf)?)
    }

    fn link_target(&mut self, _node: &Node) -> Result<Vec<u8>, TreeError> {
        // The format has no symbolic links, so no node a walk yields is one and this is reached
        // only by a caller that did not look at the kind it was handed.
        Err(TreeError::Malformed {
            family: Family::ExFat,
            detail: "an exFAT volume holds no symbolic links".to_string(),
        })
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<Node>, TreeError> {
        let node = self.lookup(path).map_err(|e| match e {
            ReadError::NotFound { .. } | ReadError::NotADirectory { .. } => TreeError::NotFound {
                family: Family::ExFat,
                path: path.to_vec(),
            },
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
            return Err(crate::tree::not_a_directory(Family::ExFat));
        }
        let entries = self.read_dir(dir)?.into_iter().map(|e| (e.name, e.node));
        Ok(crate::tree::listed(Family::ExFat, self.policy, entries)?
            .into_iter()
            .map(|(name, node)| Child::new(name, node_kind(&node), node))
            .collect())
    }

    fn child(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Child<Node>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::ExFat));
        }
        let found = self.find_held(dir, name)?;
        Ok(found.map(|(name, node)| Child::new(name, node_kind(&node), node)))
    }

    /// In clusters: the volume's cluster count, and the clusters its allocation bitmap marks
    /// free. The boot sector's percentage in use is a hint a driver keeps outside the boot
    /// checksum and need not keep current, so it is not read.
    fn usage(&mut self) -> Result<Usage, TreeError> {
        if !self.bitmap_is_whole() {
            return Err(ReadError::BitmapWrongSize {
                bytes: self.bitmap.bytes,
                clusters: self.layout.cluster_count,
            }
            .into());
        }
        let met: Vec<BadRange> = self.listed_bitmap(0..u64::MAX)?.collect();
        self.holding(|_, deviations| {
            deviations.listed_record(
                "the allocation bitmap",
                &met,
                Category::AllocationBitmap,
                Location::default(),
            )
        })?;
        let census = self.census(None)?;
        let total = u64::from(self.layout.cluster_count);
        Ok(Usage::new(
            u64::from(self.layout.bytes_per_cluster),
            total,
            total - census.in_use,
        ))
    }
}

/// What a node is, in the shared frame's words: the one projection a walk, a lookup and a
/// listing all go through. An exFAT node is a directory or a file and nothing else.
fn node_kind(node: &Node) -> NodeKind {
    if node.is_dir() {
        NodeKind::Directory
    } else {
        NodeKind::File {
            size: node.data_length,
        }
    }
}

/// What the allocation bitmap says of every cluster, counted once for a scan and for a
/// volume's usage.
struct Census {
    /// The clusters it marks in use.
    in_use: u64,
    /// Those that no chain the census was handed holds.
    lost: u64,
    /// The first of them.
    first_lost: Option<u32>,
}

/// The shared walk failure over this family's read error.
type WalkFail<E> = crate::tree::WalkFail<ReadError, E>;

/// What makes `?` on a [`ReadError`] work inside a walk through the shared surface. Written per
/// family because a blanket implementation would collide with the reflexive one.
impl<E> From<ReadError> for WalkFail<E> {
    fn from(err: ReadError) -> Self {
        WalkFail::Read(err)
    }
}

/// A directory entry set being assembled, slot by slot.
///
/// The raw bytes are kept because the set's checksum is over exactly them, and because a set
/// spans as many clusters as it needs — so the assembler is what carries a set across a cluster
/// boundary rather than the reader holding two clusters at once.
struct PendingSet {
    /// The primary entry's index within its directory.
    index: u32,
    /// Entries the primary entry says follow it.
    want: usize,
    /// The set's bytes so far, the primary entry included.
    bytes: Vec<u8>,
    /// Where its first two entries are.
    place: EntryPlace,
    /// Whether the primary is a benign one this reader does not interpret, rather than a file.
    benign: bool,
}

impl PendingSet {
    /// A set opened by the primary entry in `slot`, expecting `secondary` entries behind it.
    fn new(slot: &Slot, secondary: u8, benign: bool) -> Self {
        let want = usize::from(secondary);
        let mut bytes = Vec::with_capacity((want + 1) * DIR_ENTRY_SIZE);
        bytes.extend_from_slice(&slot.bytes);
        Self {
            index: slot.index,
            want,
            bytes,
            place: EntryPlace {
                file: slot.at,
                stream: slot.at,
            },
            benign,
        }
    }

    /// Take one more entry.
    fn push(&mut self, slot: &Slot) {
        if self.have() == 0 {
            self.place.stream = slot.at;
        }
        self.bytes.extend_from_slice(&slot.bytes);
    }

    /// Entries taken so far, the file entry excepted.
    fn have(&self) -> usize {
        self.bytes.len() / DIR_ENTRY_SIZE - 1
    }

    /// Whether every entry the file entry declared has arrived.
    fn is_complete(&self) -> bool {
        self.have() >= self.want
    }
}

/// The three instants a file entry records, with each one's recorded zone applied.
///
/// The packed words are a *local* time and the byte beside them says which locality, so the
/// instant is the decoded time less the offset. An entry recording no offset is read by the zone
/// of `clock`, and [`Times`] says which of the three that happened to.
fn times_of(file: &FileEntry, clock: &WriterClock) -> Times {
    let at = |field: u32, tenth: u8, offset: u8| {
        let stamp = unpack_timestamp(field, tenth);
        let minutes = utc_offset_minutes(offset);
        let (instant, doubt) = match minutes {
            Some(minutes) => (clock.instant_in(stamp, minutes), None),
            None => clock.instant(stamp),
        };
        (instant, minutes, doubt)
    };
    let (create, create_offset, create_doubt) =
        at(file.create, file.create_tenth, file.create_utc_offset);
    let (modify, modify_offset, modify_doubt) =
        at(file.modify, file.modify_tenth, file.modify_utc_offset);
    // The access field has no hundredths byte, which is the whole of what "granular to two
    // seconds" means for it.
    let (access, access_offset, access_doubt) = at(file.access, 0, file.access_utc_offset);
    Times {
        create,
        access,
        modify,
        create_offset,
        access_offset,
        modify_offset,
        create_doubt,
        access_doubt,
        modify_doubt,
    }
}

/// `units` as UTF-8, and whether they were well-formed UTF-16.
///
/// A unit standing for no character becomes U+FFFD rather than stopping the decode: a name that
/// cannot be spelled is still a name a lenient read must be able to enumerate, and the caller
/// reports the fact separately.
fn decode_utf16(units: &[u16]) -> (Vec<u8>, bool) {
    let mut out = String::with_capacity(units.len());
    let mut well_formed = true;
    for ch in char::decode_utf16(units.iter().copied()) {
        match ch {
            Ok(ch) => out.push(ch),
            Err(_) => {
                well_formed = false;
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    (out.into_bytes(), well_formed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exfat::ondisk::{
        BOOT_CHECKSUM_SKIPS, END_OF_CHAIN, RECOMMENDED_UPCASE_TABLE, SECONDARY_NO_FAT_CHAIN,
        UTC_OFFSET, UTC_OFFSET_VALID, write_checksum_sector, write_upcase_table,
    };
    use crate::exfat::{FormatOptions, VolumeLabel, format};
    use crate::fidelity::Property;
    use crate::finding::Finding;
    use crate::source::{Metadata, TreeBuilder};
    use crate::time::DosTimestamp;
    use std::io::Cursor;

    /// An instant every field of an entry holds exactly, so nothing under test is also
    /// exercising a rounding.
    const TIME: Timestamp = Timestamp {
        secs: 1_426_325_212,
        nanos: 0,
    };

    /// The volume every case below is built on: 64 MiB, which convention formats at
    /// four-kilobyte clusters and whose up-case table therefore spans two of them.
    const VOLUME: u64 = 64 << 20;

    fn meta(mode: u16) -> Metadata {
        Metadata::new(mode, TIME)
    }

    /// A tree with a subdirectory, a file in it, an empty file, a file spanning more than one
    /// cluster, and a name that needs more than one name entry.
    fn tree() -> TreeBuilder {
        TreeBuilder::new()
            .directory(b"/DCIM".to_vec(), meta(0o755))
            .file(b"/DCIM/READY.TXT".to_vec(), b"hello\n", meta(0o644))
            .file(b"/DCIM/EMPTY.BIN".to_vec(), b"", meta(0o644))
            .file(
                b"/DCIM/A name long enough to need two entries.txt".to_vec(),
                b"two",
                meta(0o444),
            )
            .file(b"/BIG.BIN".to_vec(), vec![0x5a; 9_000], meta(0o644))
    }

    /// `source` formatted onto a volume of the usual size, as bytes.
    fn image_of(source: TreeBuilder) -> Vec<u8> {
        format(source, VOLUME, FormatOptions::new(0x1234_5678))
            .expect("format")
            .into_bytes()
    }

    /// The tree above, formatted.
    fn image() -> Vec<u8> {
        image_of(tree())
    }

    /// A reader over `bytes`, opened strictly.
    fn reader(bytes: &[u8]) -> Reader<Cursor<&[u8]>> {
        Reader::open(Cursor::new(bytes)).expect("open")
    }

    /// A reader over `bytes`, opened leniently, so a case can scan an image a strict read
    /// would refuse.
    fn lenient(bytes: &[u8]) -> Reader<Cursor<&[u8]>> {
        Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open leniently")
    }

    /// The failure opening `bytes` under `policy`.
    ///
    /// A helper rather than `expect_err`, since a [`Reader`] holds a source and is not a
    /// value to render — so the `Err` side is unwrapped by matching rather than by requiring
    /// the `Ok` side to be printable.
    ///
    /// What a strict open stops at, a lenient one that opens the same bytes says it went past.
    fn open_err(bytes: &[u8], policy: ReadPolicy) -> ReadError {
        let open =
            |policy| Reader::open_with(Cursor::new(bytes), &OpenOptions::new().policy(policy));
        let err = match open(policy) {
            Err(e) => e,
            Ok(_) => panic!("the image was expected to be refused and was not"),
        };
        if let Ok(r) = open(ReadPolicy::Lenient) {
            assert_passed(&r, &err);
        }
        err
    }

    /// Assert that `r`, a lenient reader, says it went past `err`.
    fn assert_passed(r: &Reader<Cursor<&[u8]>>, err: &ReadError) {
        let passed = r.passed_deviations().findings();
        assert!(
            passed.iter().any(|f| f.detail == err.to_string()),
            "{err}: {passed:#?}"
        );
    }

    /// The root directory's entries, read strictly.
    fn root_entries(bytes: &[u8]) -> Result<Vec<Entry>, ReadError> {
        let mut r = reader(bytes);
        let root = r.root();
        r.read_dir(&root)
    }

    /// The root directory's entries, read leniently, so a deviation is gone past rather than
    /// fatal, and is one the reader says it went past.
    fn root_entries_lenient(bytes: &[u8]) -> Vec<Entry> {
        let mut r = lenient(bytes);
        let root = r.root();
        let entries = r.read_dir(&root).expect("a lenient read carries on");
        if let Ok(mut strict) = Reader::open(Cursor::new(bytes)) {
            match strict.read_dir(&root) {
                Ok(_) => assert!(r.passed_deviations().is_empty()),
                Err(err) => assert_passed(&r, &err),
            }
        }
        entries
    }

    /// Every path a walk reaches, in the order it yields them.
    fn paths(bytes: &[u8]) -> Vec<Vec<u8>> {
        reader(bytes)
            .walk()
            .expect("walk")
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    /// Every path a lenient walk reaches, for a case whose image a strict one refuses.
    fn lenient_paths(bytes: &[u8]) -> Vec<Vec<u8>> {
        lenient(bytes)
            .walk()
            .expect("a lenient walk")
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    /// The byte offset of cluster `n`, for a case that patches an image.
    fn cluster_at(bytes: &[u8], n: u32) -> usize {
        reader(bytes)
            .layout()
            .cluster_start_byte(n)
            .expect("a cluster the volume has") as usize
    }

    /// Where the entry set naming `name` begins, as a byte offset into `bytes`.
    ///
    /// Found by walking the directory's slots rather than computed, so a case that patches a
    /// set stays correct when the order a directory is written in changes.
    fn set_at(bytes: &[u8], dir_cluster: u32, name: &str) -> usize {
        let want: Vec<u16> = name.encode_utf16().collect();
        let at = cluster_at(bytes, dir_cluster);
        let cluster = reader(bytes).layout().bytes_per_cluster as usize;
        let mut slot = 0;
        while (slot + 1) * DIR_ENTRY_SIZE <= cluster {
            let start = at + slot * DIR_ENTRY_SIZE;
            let entry = &bytes[start..start + DIR_ENTRY_SIZE];
            if EntryType(entry[0]) == EntryType::FILE {
                let secondary = usize::from(entry[1]);
                let stream = &bytes[start + DIR_ENTRY_SIZE..start + 2 * DIR_ENTRY_SIZE];
                let length = usize::from(stream[3]);
                let mut units = Vec::new();
                for n in 2..=secondary {
                    let e = &bytes[start + n * DIR_ENTRY_SIZE..start + (n + 1) * DIR_ENTRY_SIZE];
                    if EntryType(e[0]) != EntryType::FILE_NAME {
                        continue;
                    }
                    for pair in e[2..].as_chunks::<2>().0 {
                        units.push(u16::from_le_bytes(*pair));
                    }
                }
                units.truncate(length);
                if units == want {
                    return start;
                }
                slot += secondary + 1;
                continue;
            }
            slot += 1;
        }
        panic!("no entry set names {name} in cluster {dir_cluster}");
    }

    /// Recompute and patch the set checksum of the set at `at`, so a case that changes one
    /// field of a set is testing that field rather than the checksum.
    fn refresh_set_checksum(bytes: &mut [u8], at: usize) {
        let slots = usize::from(bytes[at + 1]) + 1;
        let checksum = entry_set_checksum(&bytes[at..at + slots * DIR_ENTRY_SIZE]);
        bytes[at + 2..at + 4].copy_from_slice(&checksum.to_le_bytes());
    }

    /// Recompute and patch the checksum of the boot region beginning at `sector`, so a case
    /// that changes a boot field is testing that field rather than the checksum.
    ///
    /// The sector size comes from the main boot sector's own shift, which is where a reader
    /// gets it and the one field this cannot be told.
    fn refresh_boot_checksum(bytes: &mut [u8], sector: u64) {
        let size = 1usize << bytes[108];
        let at = sector as usize * size;
        let covered = boot_checksum(&bytes[at..at + 11 * size]);
        write_checksum_sector(&mut bytes[at + 11 * size..at + 12 * size], covered);
    }

    /// Every finding a lenient scan of `bytes` reports.
    fn scan_of(bytes: &[u8]) -> Vec<Finding> {
        lenient(bytes).scan().to_report().findings().to_vec()
    }

    // -- the round trip -----------------------------------------------------------------

    /// A directory of ten files, `n0.txt` to `n9.txt`, which the writer lays down in that
    /// order.
    fn ten_names() -> Vec<u8> {
        let mut tree = TreeBuilder::new().directory(b"/d".to_vec(), meta(0o755));
        for i in 0..10 {
            tree = tree.file(format!("/d/n{i}.txt").into_bytes(), b"x", meta(0o644));
        }
        image_of(tree)
    }

    #[test]
    fn a_volume_longer_than_its_region_is_refused_strictly_and_read_leniently() {
        // A volume a mebibyte into a disk, and a neighbour's bytes after it.
        const BASE: u64 = 1 << 20;
        let image = image();
        let len = image.len() as u64;
        let mut disk = vec![0u8; BASE as usize];
        disk.extend_from_slice(&image);
        disk.extend(vec![0xee; 1 << 20]);
        // In a partition a byte short of the volume, the boot sector records one sector more
        // than the source holds whole. A strict open refuses it. A lenient one reads every
        // sector the source does hold as it is, says it went past the source's end, and a file
        // reads; the scan says how far short the source is. Without the partition's end, the
        // neighbour's bytes would make up the difference and nothing would be said.
        let sectors = reader(&image).layout().volume_length;
        let short = ReadError::SourceTooShort {
            sectors,
            held: sectors - 1,
        };
        let cut = OpenOptions::new().base(BASE).len(len - 1);
        let err = Reader::open_with(Cursor::new(disk.as_slice()), &cut)
            .map(drop)
            .expect_err("a strict open refuses it");
        assert_eq!(err, short);
        let mut r = Reader::open_with(
            Cursor::new(disk.as_slice()),
            &cut.policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open reads on");
        assert_passed(&r, &short);
        let file = r.lookup(b"/DCIM/READY.TXT").expect("the file");
        assert_eq!(r.read_data(&file).expect("its bytes"), b"hello\n");
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == short.to_string() && a.severity == Severity::Structural),
            "{}",
            report.to_report().to_table()
        );
        // The partition that holds it whole, and the disk with no partition named, both read
        // the volume as it was written.
        for options in [
            OpenOptions::new().base(BASE).len(len),
            OpenOptions::new().base(BASE),
        ] {
            let mut r = Reader::open_with(Cursor::new(disk.as_slice()), &options).expect("open");
            assert!(r.scan().is_clean());
            let file = r.lookup(b"/DCIM/READY.TXT").expect("the file");
            assert_eq!(r.read_data(&file).expect("its bytes"), b"hello\n");
        }
    }

    #[test]
    fn a_lookup_reads_a_directory_only_as_far_as_its_name() {
        // A lookup streams the directory as ext's does: it gathers nothing, so the cap on
        // what a walk gathers is not its business, and a directory longer than the cap still
        // resolves every name in it.
        let bytes = ten_names();
        let mut r = Reader::open_with(
            Cursor::new(bytes.as_slice()),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(3)),
        )
        .expect("open");
        let dir = r.lookup(b"/d").expect("the directory");
        assert!(matches!(
            r.read_dir(&dir),
            Err(ReadError::WalkTooLarge { limit: 3 })
        ));
        for name in [&b"/d/n0.txt"[..], b"/d/n9.txt", b"/D/N9.TXT"] {
            assert!(
                r.lookup(name).is_ok(),
                "{} is past the cap and found",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn an_entry_past_the_match_does_not_refuse_a_strict_lookup() {
        // The lookup stops at its name, so an entry set it never reads cannot refuse it. One
        // it does read on the way still does, as a listing of the directory does.
        let mut bytes = ten_names();
        let dir = reader(&bytes)
            .lookup(b"/d")
            .expect("look up")
            .storage
            .first_cluster()
            .expect("a directory has an allocation");
        let set = set_at(&bytes, dir, "n5.txt");
        bytes[set + 2] ^= 0xff;
        let mut r = reader(&bytes);
        let dir = r.lookup(b"/d").expect("the directory");
        assert!(matches!(
            r.read_dir(&dir),
            Err(ReadError::SetChecksumMismatch { .. })
        ));
        assert!(r.lookup(b"/d/n2.txt").is_ok(), "before the bad set");
        assert!(
            matches!(
                r.lookup(b"/d/n8.txt"),
                Err(ReadError::SetChecksumMismatch { .. })
            ),
            "past it, the lookup reads it on the way"
        );
        // A name matched through the up-case table reads on to the end in case an exact one
        // follows, so it meets the bad set too.
        assert!(r.lookup(b"/d/N2.TXT").is_err());
    }

    #[test]
    fn a_tree_written_by_this_crate_reads_back_whole() {
        // The claim the whole family rests on: a format followed by a strict open is a round
        // trip. Every path, in order, and every byte of every file.
        let bytes = image();
        assert_eq!(
            paths(&bytes),
            vec![
                b"/BIG.BIN".to_vec(),
                b"/DCIM".to_vec(),
                b"/DCIM/A name long enough to need two entries.txt".to_vec(),
                b"/DCIM/EMPTY.BIN".to_vec(),
                b"/DCIM/READY.TXT".to_vec(),
            ]
        );

        let mut r = reader(&bytes);
        for (path, contents) in [
            (&b"/DCIM/READY.TXT"[..], &b"hello\n"[..]),
            (b"/DCIM/EMPTY.BIN", b""),
            (b"/DCIM/A name long enough to need two entries.txt", b"two"),
        ] {
            let node = r.lookup(path).expect("look the path up");
            assert_eq!(r.read_data(&node).expect("read"), contents, "{path:?}");
        }
        let big = r.lookup(b"/BIG.BIN").expect("look /BIG.BIN up");
        assert_eq!(r.read_data(&big).expect("read"), vec![0x5a; 9_000]);
        assert!(r.scan().is_clean(), "{}", r.scan().to_report().to_table());
    }

    #[test]
    fn a_layout_read_back_is_the_layout_that_was_planned() {
        // Recovered rather than recomputed, which is what makes the two halves of the family
        // one thing: the four fields no boot sector records are what the root directory said,
        // and they agree with what the planner placed.
        let image = format(tree(), VOLUME, FormatOptions::new(0x1234_5678)).expect("format");
        let planned = *image.layout();
        let bytes = image.into_bytes();
        assert_eq!(reader(&bytes).layout(), &planned);
    }

    #[test]
    fn the_times_an_entry_records_come_back_as_the_instants_that_went_in() {
        let bytes = image();
        let mut r = reader(&bytes);
        let node = r.lookup(b"/DCIM/READY.TXT").expect("look up");
        let times = node.times.expect("a file has times");
        assert_eq!(times.modify, TIME);
        assert_eq!(times.access, TIME);
        // A volume this crate writes records that its times are UTC rather than leaving a
        // reader to guess, which is a zero offset *recorded* and not an absent one.
        assert_eq!(times.modify_offset, Some(0));
        assert_eq!(times.access_offset, Some(0));
        assert_eq!(times.create_offset, Some(0));
        // The root has no entry, so it has no times at all rather than invented ones.
        assert_eq!(r.root().times, None);
    }

    #[test]
    fn a_zone_offset_moves_the_instant_and_an_absent_one_reads_as_utc() {
        // The field FAT does not have. The packed words are a local time, so the same words
        // beside two offsets are two instants — and a reader that ignored the byte would
        // report a photograph taken in Auckland as having been taken thirteen hours earlier.
        let mut file = FileEntry::read_from(&{
            let mut buf = [0u8; DIR_ENTRY_SIZE];
            buf[0] = EntryType::FILE.0;
            buf
        })
        .expect("a file entry");
        let stamp = DosTimestamp::encode(TIME).expect("in range");
        file.create = super::super::ondisk::pack_timestamp(stamp);
        file.modify = file.create;
        file.access = file.create;
        file.create_tenth = stamp.tenth;
        file.modify_tenth = stamp.tenth;

        // UTC recorded.
        file.create_utc_offset = UTC_OFFSET;
        file.modify_utc_offset = UTC_OFFSET;
        file.access_utc_offset = UTC_OFFSET;
        assert_eq!(times_of(&file, &WriterClock::new()).modify, TIME);

        // One hour east: the local words say the same thing and the instant is an hour
        // earlier.
        file.modify_utc_offset = UTC_OFFSET_VALID | 0x04;
        let east = times_of(&file, &WriterClock::new());
        assert_eq!(east.modify.secs, TIME.secs - 3600);
        assert_eq!(east.modify_offset, Some(60));

        // Nothing recorded: read as UTC, and said to have been unqualified.
        file.modify_utc_offset = 0;
        let bare = times_of(&file, &WriterClock::new());
        assert_eq!(bare.modify, TIME);
        assert_eq!(bare.modify_offset, None);
    }

    #[test]
    fn a_volume_answers_to_the_name_its_root_directory_records() {
        let labelled = format(
            TreeBuilder::new(),
            VOLUME,
            FormatOptions::new(1).label(VolumeLabel::new("CARD").expect("a label")),
        )
        .expect("format")
        .into_bytes();
        assert_eq!(reader(&labelled).volume_label(), Some(&b"CARD"[..]));

        // A volume with no name carries the entry all the same, with a character count of
        // zero — which is the volume having no name rather than an entry to report.
        let unnamed = image_of(TreeBuilder::new());
        assert_eq!(reader(&unnamed).volume_label(), None);
    }

    #[test]
    fn a_label_field_the_reader_cannot_read_as_a_name_is_named_rather_than_invented() {
        // `CharacterCount` runs 0 to 11 and the field is eleven units wide, so a larger count
        // names units that are not there. `libexfat` writes one and `fsck.exfat` calls the
        // volume clean, so this is a volume a reader meets.
        let mut bytes = image_of(TreeBuilder::new());
        let root = cluster_at(&bytes, reader(&bytes).layout().first_cluster_of_root);
        assert_eq!(bytes[root], EntryType::VOLUME_LABEL.0, "the first slot");
        bytes[root + 1] = 200;

        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(
            matches!(
                err,
                ReadError::LabelTooLong {
                    count: 200,
                    limit: MAX_LABEL_UNITS
                }
            ),
            "{err}"
        );

        // And the half that makes the clamp worth reporting rather than merely doing. The
        // field of an unnamed volume is eleven zero units, so a reader that clamped in
        // silence would turn "no name" into a name of eleven NULs — a name this crate's
        // writer refuses to produce, because a label holding one is a label every
        // implementation that reads the field as terminated would read differently.
        let mut r = lenient(&bytes);
        assert_eq!(r.volume_label(), None);
        let details: Vec<_> = r
            .scan()
            .to_report()
            .findings()
            .iter()
            .map(|f| f.detail.clone())
            .collect();
        assert!(
            details.iter().any(|d| d.contains("carries a NUL")),
            "{details:#?}"
        );
    }

    #[test]
    fn a_label_carrying_a_character_a_name_may_not_hold_is_named_and_handed_back() {
        // A label reserves the characters a file name does. The writer refuses one, so this is
        // a volume someone else wrote: a strict read refuses it, and a lenient one reads the
        // label as the volume states it and reports the character.
        let label = crate::exfat::VolumeLabel::new("AXB").expect("a label");
        let mut bytes = format(
            TreeBuilder::new(),
            VOLUME,
            FormatOptions::new(0x1234_5678).label(label),
        )
        .expect("format")
        .into_bytes();
        let root = cluster_at(&bytes, reader(&bytes).layout().first_cluster_of_root);
        assert_eq!(bytes[root], EntryType::VOLUME_LABEL.0, "the first slot");
        // The label's units begin at byte 2 of the entry, two bytes each; the second is `X`.
        bytes[root + 4..root + 6].copy_from_slice(&u16::from(b'/').to_le_bytes());

        assert!(matches!(
            open_err(&bytes, ReadPolicy::Strict),
            ReadError::LabelForbiddenCharacter { ch: '/' }
        ));
        let mut r = lenient(&bytes);
        assert_eq!(r.volume_label(), Some(&b"A/B"[..]));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("'/'") && a.severity == Severity::Conformance)
        );
    }

    /// Where the root's first entry of `entry_type` begins, as a byte offset into `bytes`.
    fn root_resident(bytes: &[u8], entry_type: EntryType) -> usize {
        let root = cluster_at(bytes, reader(bytes).layout().first_cluster_of_root);
        let slots = reader(bytes).layout().bytes_per_cluster as usize / DIR_ENTRY_SIZE;
        (0..slots)
            .map(|n| root + n * DIR_ENTRY_SIZE)
            .find(|at| bytes[*at] == entry_type.0)
            .expect("the resident's entry")
    }

    #[test]
    fn a_bitmap_beginning_outside_the_heap_is_named_once_and_asked_nothing() {
        // The bitmap's entry made to name a cluster the heap does not have. Nothing can be
        // asked of such a bitmap, which a strict open refuses the volume for. A scan says it
        // where the open met it, and says it once however many streams the tree holds.
        let mut bytes = image();
        let entry = root_resident(&bytes, EntryType::ALLOCATION_BITMAP);
        let beyond = FIRST_CLUSTER + reader(&bytes).layout().cluster_count;
        bytes[entry + 20..entry + 24].copy_from_slice(&beyond.to_le_bytes());

        let err = open_err(&bytes, ReadPolicy::Strict);
        assert_eq!(err, ReadError::ClusterOutOfRange { cluster: beyond });
        let report = lenient(&bytes).scan();
        let said = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains(&err.to_string()))
            .count();
        assert_eq!(said, 1, "{}", report.to_report().to_table());
    }

    #[test]
    fn an_up_case_table_that_cannot_be_followed_leaves_the_mappings_the_format_fixes() {
        // The table spans clusters here, is made a chain by the entry that names it, and has
        // its first link made a value no chain holds. A strict open names the link. A lenient
        // one opens the volume and folds the characters every volume folds alike, and a scan
        // says the link once and judges no name by a folding it does not have.
        let mut bytes =
            image_of(tree().file("/caf\u{e9}.txt".to_string().into_bytes(), b"", meta(0o644)));
        let entry = root_resident(&bytes, EntryType::UPCASE_TABLE);
        let first = u32::from_le_bytes(bytes[entry + 20..entry + 24].try_into().unwrap());
        let length = u64::from_le_bytes(bytes[entry + 24..entry + 32].try_into().unwrap());
        assert!(length > u64::from(reader(&bytes).layout().bytes_per_cluster));
        link(&mut bytes, first, 1);

        let err = open_err(&bytes, ReadPolicy::Strict);
        assert_eq!(
            err,
            ReadError::BadChainEntry {
                cluster: first,
                entry: 1
            }
        );
        let mut r = lenient(&bytes);
        assert!(r.lookup(b"/DCIM/READY.TXT").is_ok());
        assert!(r.lookup(b"/dcim/ready.txt").is_ok());
        assert!(
            matches!(
                r.lookup("/CAF\u{c9}.TXT".as_bytes()),
                Err(ReadError::NotFound { .. })
            ),
            "a folding the format does not fix is the table's, which is not read"
        );
        let report = r.scan();
        let said: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.severity >= Severity::Integrity)
            .map(|a| a.detail.clone())
            .collect();
        assert_eq!(said, [err.to_string()], "{}", report.to_report().to_table());
    }

    #[test]
    fn two_names_read_with_a_replacement_character_are_not_called_one_name() {
        // Two names made different lone surrogates, which read as one text. Each is named
        // for what it is, and the pair is not reported as two entries one name reaches: what
        // they share is the character standing in for units the text does not hold. A path holds
        // the text, so a walk has room for one of the two, and says it left the other out.
        let mut bytes = image_of(
            TreeBuilder::new()
                .file(b"/A.TXT".to_vec(), b"a", meta(0o644))
                .file(b"/B.TXT".to_vec(), b"b", meta(0o644)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        for (name, unit) in [("A.TXT", 0xD800u16), ("B.TXT", 0xD801)] {
            let set = set_at(&bytes, root, name);
            let name_entry = set + 2 * DIR_ENTRY_SIZE;
            bytes[name_entry + 2..name_entry + 4].copy_from_slice(&unit.to_le_bytes());
            let units: Vec<u16> = (0..5)
                .map(|n| {
                    u16::from_le_bytes([
                        bytes[name_entry + 2 + 2 * n],
                        bytes[name_entry + 3 + 2 * n],
                    ])
                })
                .collect();
            let hash = name_hash(&reader(&bytes).upcase.fold(&units));
            let stream = set + DIR_ENTRY_SIZE;
            bytes[stream + 4..stream + 6].copy_from_slice(&hash.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
        }
        let report = lenient(&bytes).scan();
        let ill_formed = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("is not well-formed UTF-16"))
            .count();
        assert_eq!(ill_formed, 3, "{}", report.to_report().to_table());
        assert!(report.to_report().to_table().contains("read as one text"));
        let mut r = lenient(&bytes);
        assert_eq!(r.walk().expect("a lenient walk").len(), 1);
        assert!(
            r.passed_deviations()
                .findings()
                .iter()
                .any(|f| f.detail.contains("read as one text"))
        );
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.severity == Severity::Integrity),
            "{}",
            report.to_report().to_table()
        );
    }

    #[test]
    fn a_label_that_is_not_well_formed_utf16_is_named_and_handed_back() {
        let mut bytes = image_of(TreeBuilder::new());
        let root = cluster_at(&bytes, reader(&bytes).layout().first_cluster_of_root);
        assert_eq!(bytes[root], EntryType::VOLUME_LABEL.0, "the first slot");
        bytes[root + 1] = 2;
        bytes[root + 2..root + 4].copy_from_slice(&0xD800u16.to_le_bytes());
        bytes[root + 4..root + 6].copy_from_slice(&u16::from(b'A').to_le_bytes());

        let err = open_err(&bytes, ReadPolicy::Strict);
        assert_eq!(err, ReadError::IllFormedLabel);
        let mut r = lenient(&bytes);
        assert_eq!(r.volume_label(), Some("\u{fffd}A".as_bytes()));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.detail == err.to_string())
        );
    }

    #[test]
    fn a_read_through_a_small_buffer_reads_the_sectors_it_covers() {
        // A file read a sector's worth at a time, on a volume whose cluster is many sectors:
        // each call reads what it hands back, where reading the cluster whole would read the
        // cluster once per call.
        let content: Vec<u8> = (0..40_000u32).map(|n| (n % 251) as u8).collect();
        let bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), content.clone(), meta(0o644)));
        let (bytes_per_sector, bytes_per_cluster) = {
            let r = reader(&bytes);
            (
                r.layout().bytes_per_sector as usize,
                r.layout().bytes_per_cluster as usize,
            )
        };
        assert!(bytes_per_cluster >= 4 * bytes_per_sector);
        let (source, reads) = crate::io::Counting::new(bytes);
        let mut r = Reader::open(source).expect("open");
        let node = r.lookup(b"/F.BIN").expect("look up");
        let before = reads.borrow().len();
        let mut read = Vec::new();
        let mut window = vec![0u8; bytes_per_sector];
        // Begun mid-sector, so a call straddles two.
        let mut offset = 100u64;
        read.extend_from_slice(&content[..100]);
        loop {
            let filled = r.read_into(&node, offset, &mut window).expect("read");
            if filled == 0 {
                break;
            }
            read.extend_from_slice(&window[..filled]);
            offset += filled as u64;
        }
        assert_eq!(read, content);
        let largest = reads.borrow()[before..]
            .iter()
            .map(|(_, len)| *len)
            .max()
            .expect("the file was read");
        assert!(
            largest <= 2 * bytes_per_sector,
            "one call read {largest} bytes for a {bytes_per_sector}-byte window"
        );
    }

    #[test]
    fn a_bitmap_entry_contradicting_a_one_table_volume_is_named() {
        // The identifier says which of two bitmaps an entry is, and a volume with one
        // allocation table has one bitmap: the first. The bits above it are reserved. The
        // entry carries no checksum, so the change is the whole of the case.
        let bytes = image_of(TreeBuilder::new());
        let root_cluster = reader(&bytes).layout().first_cluster_of_root;
        let root = cluster_at(&bytes, root_cluster);
        let slots = reader(&bytes).layout().bytes_per_cluster as usize / DIR_ENTRY_SIZE;
        let entry = (0..slots)
            .map(|n| root + n * DIR_ENTRY_SIZE)
            .find(|at| bytes[*at] == EntryType::ALLOCATION_BITMAP.0)
            .expect("the bitmap's entry");
        assert_eq!(bytes[entry + 1], 0, "the writer names the first bitmap");
        for (flags, what) in [(0x01u8, "the second bitmap"), (0x80, "a reserved bit")] {
            let mut bytes = bytes.clone();
            bytes[entry + 1] = flags;
            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(
                match flags {
                    0x01 => matches!(err, ReadError::SecondBitmap),
                    _ => matches!(err, ReadError::BitmapReservedFlags { bits: 0x80 }),
                },
                "{what}: {err}"
            );
            let report = lenient(&bytes).scan();
            assert!(
                report
                    .anomalies()
                    .iter()
                    .any(|a| a.category == Category::AllocationBitmap
                        && a.severity == Severity::Conformance),
                "{what}: {:?}",
                report.anomalies()
            );
        }
    }

    #[test]
    fn an_empty_streams_flags_are_held_to_the_format_as_an_allocated_ones_are() {
        // The writer's `stream_flags` rule from the reading side: every stream extension
        // declares an allocation possible, and only one that addresses clusters declares them
        // contiguous. An empty file's stream addresses none, so neither half was judged there.
        use super::super::ondisk::SECONDARY_NO_FAT_CHAIN;

        let bytes = image_of(TreeBuilder::new().file(b"/E.BIN".to_vec(), b"", meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "E.BIN");
        let stream = stream_at(set);
        assert_eq!(
            bytes[stream + 1],
            SECONDARY_ALLOCATION_POSSIBLE,
            "the writer's shape for an empty stream"
        );
        for flags in [0, SECONDARY_ALLOCATION_POSSIBLE | SECONDARY_NO_FAT_CHAIN] {
            let mut bytes = bytes.clone();
            bytes[stream + 1] = flags;
            refresh_set_checksum(&mut bytes, set);
            let err = root_entries(&bytes).expect_err("a strict read refuses it");
            assert!(
                if flags == 0 {
                    matches!(err, ReadError::AllocationNotPossible { .. })
                } else {
                    matches!(err, ReadError::NoFatChainWithoutAllocation { .. })
                },
                "flags {flags:#04x}: {err}"
            );
            assert_eq!(err.anomaly().severity, Severity::Conformance);
            assert!(
                !lenient(&bytes).scan().is_clean(),
                "flags {flags:#04x}: a scan names it"
            );
        }
    }

    #[test]
    fn what_an_open_holds_of_a_root_full_of_duplicates_is_the_callers_bound() {
        // Every free slot of the root carries another copy of the bitmap's entry. Each is a
        // deviation, and how many there are is the volume's to choose: a root as large as the
        // heap allows holds hundreds of thousands. A lenient open reads past them all to the
        // residents it needs, and keeps of them what the caller's bound allows, saying so.
        let mut bytes = image_of(TreeBuilder::new());
        let root = cluster_at(&bytes, reader(&bytes).layout().first_cluster_of_root);
        let slots = reader(&bytes).layout().bytes_per_cluster as usize / DIR_ENTRY_SIZE;
        let bitmap = (0..slots)
            .map(|n| root + n * DIR_ENTRY_SIZE)
            .find(|at| bytes[*at] == EntryType::ALLOCATION_BITMAP.0)
            .expect("the bitmap's entry");
        let entry = bytes[bitmap..bitmap + DIR_ENTRY_SIZE].to_vec();
        let mut copies = 0;
        for at in (0..slots).map(|n| root + n * DIR_ENTRY_SIZE) {
            if bytes[at] == 0 {
                bytes[at..at + DIR_ENTRY_SIZE].copy_from_slice(&entry);
                copies += 1;
            }
        }
        assert!(copies > 100, "the root is full of copies: {copies}");

        let bounded = OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .limits(Limits::new().max_findings(1));
        let mut r = match Reader::open_with(Cursor::new(&bytes[..]), &bounded) {
            Ok(r) => r,
            Err(e) => panic!("a lenient open reads past them: {e}"),
        };
        assert_eq!(
            r.open_anomalies.held(),
            (1, true),
            "the open holds what the bound allows, and says it held no more"
        );
        let report = r.scan();
        assert!(report.anomalies().len() <= 1);
        assert!(
            report.is_truncated(),
            "the scan's report carries the truncation"
        );

        // A strict open refuses at the first, without reading on for a verdict already
        // reached.
        assert!(matches!(
            open_err(&bytes, ReadPolicy::Strict),
            ReadError::DuplicateRootEntry {
                entry_type: "allocation bitmap",
                ..
            }
        ));
    }

    #[test]
    fn a_second_entry_of_a_kind_the_root_owns_one_of_is_named() {
        // A reader takes the first of each and steps over the rest, so a second is storage
        // nothing reads and a second answer to a question with one. The misplaced case — one
        // of these outside the root — was reported and the duplicate inside it was not.
        let bytes = image_of(TreeBuilder::new());
        let root_cluster = reader(&bytes).layout().first_cluster_of_root;
        let root = cluster_at(&bytes, root_cluster);
        for (entry_type, named) in [
            (EntryType::VOLUME_LABEL, "volume label"),
            (EntryType::ALLOCATION_BITMAP, "allocation bitmap"),
            (EntryType::UPCASE_TABLE, "up-case table"),
        ] {
            let mut bytes = bytes.clone();
            let slots = reader(&bytes).layout().bytes_per_cluster as usize / DIR_ENTRY_SIZE;
            let source = (0..slots)
                .map(|n| root + n * DIR_ENTRY_SIZE)
                .find(|at| bytes[*at] == entry_type.0)
                .expect("the entry the format writes");
            let free = (0..slots)
                .map(|n| root + n * DIR_ENTRY_SIZE)
                .find(|at| bytes[*at] == 0)
                .expect("a slot past the end marker");
            let copy: Vec<u8> = bytes[source..source + DIR_ENTRY_SIZE].to_vec();
            bytes[free..free + DIR_ENTRY_SIZE].copy_from_slice(&copy);

            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(
                matches!(err, ReadError::DuplicateRootEntry { entry_type: e, .. } if e == named),
                "{named}: {err}"
            );
        }
    }

    #[test]
    fn a_subdirectory_naming_the_roots_first_cluster_is_not_the_root() {
        // Which directory is the root is carried on the node — it is the one the format
        // records no entry for, which is what `times: None` says — rather than recomputed
        // from where its bytes are. A subdirectory whose stream extension names the root's
        // own first cluster is `Storage::Chain(root)` and is still a subdirectory, so an
        // entry the format defines one place for is misplaced inside it like any other.
        let mut bytes = image();
        let root_cluster = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root_cluster, "DCIM");
        let stream = stream_at(set);
        bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
        bytes[stream + 20..stream + 24].copy_from_slice(&root_cluster.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let mut r = lenient(&bytes);
        let node = r.lookup(b"/DCIM").expect("look up");
        assert_eq!(node.storage, Storage::Chain(root_cluster));
        let err = {
            let mut strict = reader(&bytes);
            let node = strict.lookup(b"/DCIM").expect("look up");
            strict
                .read_dir(&node)
                .expect_err("the root's own entries are misplaced in it")
        };
        assert!(matches!(err, ReadError::MisplacedRootEntry { .. }), "{err}");
    }

    #[test]
    fn a_lookup_finds_a_name_through_the_folding_the_volume_carries() {
        // exFAT lookups are case-insensitive, and what "case" means is the volume's own
        // table. So the reader finds the entry by the same rule that made `README` and
        // `readme` a pair no directory could hold.
        let bytes = image();
        let mut r = reader(&bytes);
        assert!(r.lookup(b"/dcim/ready.txt").is_ok());
        assert!(r.lookup(b"/DCIM/Ready.Txt").is_ok());
        // And a name the folding keeps apart is a name the volume does not hold.
        assert!(matches!(
            r.lookup(b"/DCIM/READY_TXT"),
            Err(ReadError::NotFound { .. })
        ));
        // A path through something that is not a directory says so rather than reporting the
        // path absent.
        assert!(matches!(
            r.lookup(b"/DCIM/READY.TXT/nothing"),
            Err(ReadError::NotADirectory { .. })
        ));
    }

    #[test]
    fn a_directorys_gathered_names_answer_as_a_read_of_it_does() {
        // More names than are gathered of one directory, so that the last are found by a read.
        let names: Vec<_> = (0..100).map(|i| format!("N\u{e4}me {i}.dat")).collect();
        let mut source = TreeBuilder::new().directory(b"/d".to_vec(), meta(0o755));
        for name in &names {
            source = source.file(format!("/d/{name}").into_bytes(), b"x", meta(0o644));
        }
        let mut bytes = image_of(source);
        let upper = names.iter().map(|name| name.to_uppercase());
        let mut asked: Vec<_> = names.iter().cloned().chain(upper).collect();
        for folds in [true, false] {
            if !folds {
                // A table that folds no letter above ASCII, so `\u{c4}` is another letter. The
                // hashes the names were written with are of the other table, which a lenient
                // read goes on past.
                install_upcase_table(&mut bytes, &ascii_only_upcase_table());
            }
            asked.push("absent".to_string());
            let mut r = lenient(&bytes);
            let dir = r.lookup(b"/d").expect("the directory");
            for (i, name) in asked.iter().enumerate() {
                let read = r.find_stored(&dir, name.as_bytes()).expect("a read");
                let gathered = r.find_held(&dir, name.as_bytes()).expect("a name");
                assert_eq!(gathered, read, "{name}");
                assert_eq!(read.is_some(), i < 100 || (folds && i < 200), "{name}");
            }
        }
    }

    #[test]
    fn an_ascent_lands_where_the_volumes_own_folding_resolves_from() {
        // This format stores no dot entry in any directory, so an ascent never had anything
        // it could be a lookup of. What it has to get right instead is the directory it
        // hands back: every component after one is found through the up-case table the
        // *volume* carries, so an ascent that landed somewhere else would resolve names
        // against the wrong directory and still fold them correctly.
        let bytes = image();
        let mut r = reader(&bytes);
        let want = r.lookup(b"/dcim/ready.txt").expect("lookup");
        // Down under one spelling, up, and back down under another.
        assert_eq!(
            r.lookup(b"/DCIM/../dcim/Ready.TXT")
                .map(|node| node.storage),
            Ok(want.storage)
        );
        assert_eq!(
            r.lookup(b"/dcim/..").map(|n| n.storage),
            Ok(r.root().storage)
        );
        // And a name the folding keeps apart is still absent after an ascent, so what the
        // ascent produced is a directory being searched rather than a lookup being skipped.
        assert!(matches!(
            r.lookup(b"/dcim/../DCIM/READY_TXT"),
            Err(ReadError::NotFound { .. })
        ));
    }

    #[test]
    fn the_folding_is_the_volumes_own_and_not_this_crates_copy_of_one() {
        // The claim a reader can only make by reading the table: fold through a volume that
        // carries a *different* mapping and the lookup follows that mapping instead. Here the
        // volume's table folds the 128 characters the format fixes and nothing else, so `Ä`
        // and `ä` are two names on it — conformant, and not what any ordinary volume does.
        let mut bytes =
            image_of(TreeBuilder::new().file("/ÄX".as_bytes().to_vec(), b"x", meta(0o644)));
        install_upcase_table(&mut bytes, &ascii_only_upcase_table());

        let mut r = reader(&bytes);
        assert_eq!(
            r.upcase().folded_units(),
            26,
            "the volume folds a to z and nothing else"
        );
        assert!(r.lookup("/ÄX".as_bytes()).is_ok());
        assert!(
            r.lookup(b"/\xc3\x84x").is_ok(),
            "ASCII folds as the format fixes it"
        );
        assert!(
            matches!(r.lookup("/äx".as_bytes()), Err(ReadError::NotFound { .. })),
            "a volume that does not fold Ä resolves it case-sensitively",
        );
        // And the same image read through the mapping every implementation writes would have
        // found it, which is what makes this a measurement rather than a tautology.
        assert_eq!(
            UpcaseTable::recommended().fold(&"äx".encode_utf16().collect::<Vec<_>>()),
            UpcaseTable::recommended().fold(&"ÄX".encode_utf16().collect::<Vec<_>>()),
        );
    }

    #[test]
    fn a_table_that_folds_ascii_otherwise_than_the_format_fixes_is_refused_strictly() {
        // A volume may fold every character but the first 128 its own way. Those 128 are fixed,
        // and a checksum that holds says only that the table is the one recorded. A table that
        // folds nothing — case-sensitive lookups, ASCII included — is one a strict read refuses
        // by naming the first mapping it breaks. A lenient read keeps the volume's own folding,
        // which is the answer a reader of that volume gets, and the scan says what is wrong.
        let mut bytes = image_of(TreeBuilder::new().file(b"/README".to_vec(), b"x", meta(0o644)));
        install_upcase_table(&mut bytes, &[super::super::ondisk::UPCASE_IDENTITY_RUN, 0]);
        assert!(matches!(
            open_err(&bytes, ReadPolicy::Strict),
            ReadError::UpcaseMandatoryMapping {
                character: 0x61,
                maps_to: 0x61
            }
        ));
        let mut r = lenient(&bytes);
        assert_eq!(r.upcase().folded_units(), 0, "the volume's own table, kept");
        assert!(matches!(
            r.lookup(b"/readme"),
            Err(ReadError::NotFound { .. })
        ));
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::UpcaseTable && a.severity == Severity::Conformance),
            "{:?}",
            report.anomalies()
        );

        // A table changing one mapping among the 128 is the same refusal, naming it. Here `a`
        // maps to `B`.
        let mut table: Vec<u16> = ascii_only_upcase_table();
        table[0x61] = 0x42;
        let mut bytes = image_of(TreeBuilder::new().file(b"/README".to_vec(), b"x", meta(0o644)));
        install_upcase_table(&mut bytes, &table);
        assert!(matches!(
            open_err(&bytes, ReadPolicy::Strict),
            ReadError::UpcaseMandatoryMapping {
                character: 0x61,
                maps_to: 0x42
            }
        ));
    }

    /// An up-case table folding the 128 characters the format fixes as it fixes them, and
    /// every character past them to itself.
    fn ascii_only_upcase_table() -> Vec<u16> {
        let mut units: Vec<u16> = (0u16..128)
            .map(|c| {
                if (0x61..=0x7a).contains(&c) {
                    c - 0x20
                } else {
                    c
                }
            })
            .collect();
        units.extend([
            super::super::ondisk::UPCASE_IDENTITY_RUN,
            (0x1_0000u32 - 128) as u16,
        ]);
        units
    }

    /// Replace the volume's up-case table with `units`, and its describing entry with what is
    /// now there, so a read objects to the folding rather than to the checksum.
    fn install_upcase_table(bytes: &mut [u8], units: &[u16]) {
        // Every offset taken before a byte of the volume is changed: past this point the
        // volume's table is not the one its entry advertises, so opening a reader over it is
        // exactly what must not be done to find one's way around it.
        let (table_at, table_bytes, entry_at) = {
            let r = reader(bytes);
            let layout = r.layout();
            let table_at = layout
                .cluster_start_byte(layout.upcase_cluster)
                .expect("a cluster") as usize;
            let root_at = layout
                .cluster_start_byte(layout.first_cluster_of_root)
                .expect("a cluster") as usize;
            let entry_at = (0..16)
                .map(|n| root_at + n * DIR_ENTRY_SIZE)
                .find(|at| bytes[*at] == EntryType::UPCASE_TABLE.0)
                .expect("the up-case table's entry");
            (table_at, layout.upcase_bytes as usize, entry_at)
        };
        let mut table = vec![0u8; units.len() * 2];
        write_upcase_table(units, &mut table).expect("write the table");
        assert!(
            table.len() <= table_bytes,
            "the table fits where the old one was"
        );
        bytes[table_at..table_at + table_bytes].fill(0);
        bytes[table_at..table_at + table.len()].copy_from_slice(&table);
        let checksum = upcase_checksum(&table);
        bytes[entry_at + 4..entry_at + 8].copy_from_slice(&checksum.to_le_bytes());
        bytes[entry_at + 24..entry_at + 32].copy_from_slice(&(table.len() as u64).to_le_bytes());
    }

    // -- the two run shapes -------------------------------------------------------------

    #[test]
    fn a_stream_chained_through_the_table_reads_the_same_as_a_consecutive_one() {
        // This writer always declares `NoFatChain`, so the chained shape is one only a
        // foreign volume produces — and the reader must follow both. The volume is rewritten
        // here into the shape this crate never emits: the flag cleared, and the chain the
        // format then requires written into the allocation table.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/BIG.BIN".to_vec(), vec![0x5a; 9_000], meta(0o644)));
        let (root, bytes_per_cluster, fat_at) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                r.layout().bytes_per_cluster,
                r.layout().fat_offset as usize * r.layout().bytes_per_sector as usize,
            )
        };
        let set = set_at(&bytes, root, "BIG.BIN");
        let stream = set + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(bytes[stream + 20..stream + 24].try_into().unwrap());
        let clusters = 9_000u32.div_ceil(bytes_per_cluster);
        assert!(clusters > 1, "the file must span more than one cluster");

        // Clear the flag and write the chain the format then requires.
        bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
        refresh_set_checksum(&mut bytes, set);
        for n in 0..clusters {
            let entry = fat_at + (first + n) as usize * 4;
            let next = if n + 1 == clusters {
                super::super::ondisk::END_OF_CHAIN
            } else {
                first + n + 1
            };
            bytes[entry..entry + 4].copy_from_slice(&next.to_le_bytes());
        }

        let mut r = reader(&bytes);
        let node = r.lookup(b"/BIG.BIN").expect("look up");
        assert_eq!(node.storage, Storage::Chain(first));
        assert_eq!(r.read_data(&node).expect("read"), vec![0x5a; 9_000]);
        assert!(r.scan().is_clean(), "{}", r.scan().to_report().to_table());
    }

    #[test]
    fn a_chain_looping_onto_itself_is_told_apart_from_a_cluster_two_streams_share() {
        // Whose claim is repeated decides what the scan says: a cluster this stream already
        // stepped through is its own chain cycling, and blaming "another stream" for it
        // would send a reader hunting for a second file that does not exist. The chain here
        // is two clusters pointing at each other under a three-cluster declared length, so
        // the third step returns to the first.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/BIG.BIN".to_vec(), vec![0x5a; 9_000], meta(0o644)));
        let (root, bytes_per_cluster, fat_at) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                r.layout().bytes_per_cluster,
                r.layout().fat_offset as usize * r.layout().bytes_per_sector as usize,
            )
        };
        let set = set_at(&bytes, root, "BIG.BIN");
        let stream = set + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(bytes[stream + 20..stream + 24].try_into().unwrap());
        assert_eq!(9_000u32.div_ceil(bytes_per_cluster), 3);

        bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
        refresh_set_checksum(&mut bytes, set);
        for (cluster, next) in [(first, first + 1), (first + 1, first)] {
            let entry = fat_at + cluster as usize * 4;
            bytes[entry..entry + 4].copy_from_slice(&next.to_le_bytes());
        }

        let mut r = reader(&bytes);
        // A read of the file stops where its chain returns: the declared length is three
        // clusters and the loop holds two, so a read that followed the chain to the length
        // would hand the first cluster out a second time as the file's third.
        let file = r.lookup(b"/BIG.BIN").expect("look up");
        assert!(
            matches!(r.read_data(&file), Err(ReadError::ChainTooLong { start, .. }) if start == first),
            "a read round the loop"
        );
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
                "the chain from cluster {first} returns to cluster {first}"
            )),
            "{said}"
        );
        assert!(
            said.contains("BIG.BIN"),
            "the owning path rides along: {said}"
        );
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("more than one stream")),
            "a loop is not a cross-link: {}",
            report.to_report().to_table()
        );
    }

    #[test]
    fn a_consecutive_run_is_read_without_consulting_the_table() {
        // What the flag *means*: the table's entries for the run are undefined, so a reader
        // that consulted them would follow whatever is there. This writes nonsense into them
        // and the read is unaffected.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/BIG.BIN".to_vec(), vec![0x5a; 9_000], meta(0o644)));
        let (root, fat_at, count) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                r.layout().fat_offset as usize * r.layout().bytes_per_sector as usize,
                r.layout().cluster_count,
            )
        };
        let stream = set_at(&bytes, root, "BIG.BIN") + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(bytes[stream + 20..stream + 24].try_into().unwrap());
        assert_ne!(bytes[stream + 1] & SECONDARY_NO_FAT_CHAIN, 0);

        for n in 0..4u32 {
            let entry = fat_at + (first + n) as usize * 4;
            bytes[entry..entry + 4].copy_from_slice(&(count - 1).to_le_bytes());
        }
        let mut r = reader(&bytes);
        let node = r.lookup(b"/BIG.BIN").expect("look up");
        assert_eq!(node.storage, Storage::Contiguous(first));
        assert_eq!(r.read_data(&node).expect("read"), vec![0x5a; 9_000]);
    }

    // -- the two lengths ----------------------------------------------------------------

    #[test]
    fn a_written_length_behind_a_declared_one_reads_as_zeros_and_stops_no_strict_read() {
        // The state every driver leaves behind and this writer never produces. It is the
        // format recording something true, so a strict read carries on and says so — and the
        // region past it reads as zeros rather than as whatever the medium last held.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 300], meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "F.BIN");
        let stream = set + DIR_ENTRY_SIZE;
        bytes[stream + 8..stream + 16].copy_from_slice(&100u64.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let mut r = reader(&bytes);
        let node = r.lookup(b"/F.BIN").expect("a strict read accepts it");
        assert_eq!(node.data_length, 300);
        assert_eq!(node.valid_data_length, 100);
        let read = r.read_data(&node).expect("read");
        assert_eq!(read.len(), 300);
        assert_eq!(&read[..100], &[0x5a; 100]);
        assert!(
            read[100..].iter().all(|b| *b == 0),
            "the tail reads as zeros"
        );

        // Said out loud, at the severity that lets a strict read carry on.
        let found = scan_of(&bytes)
            .into_iter()
            .find(|f| f.detail.contains("of them written"))
            .expect("the discrepancy is reported");
        assert_eq!(found.severity, Severity::Cosmetic);
    }

    #[test]
    fn a_written_length_past_a_declared_one_is_a_contradiction_and_is_refused() {
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 300], meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "F.BIN");
        let stream = set + DIR_ENTRY_SIZE;
        bytes[stream + 8..stream + 16].copy_from_slice(&4000u64.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(matches!(err, ReadError::ValidLengthPastEnd { .. }), "{err}");
        // And a lenient read bounds the read by the length rather than by the claim.
        let mut r = lenient(&bytes);
        let node = r.lookup(b"/F.BIN").expect("look up");
        assert_eq!(node.valid_data_length, 300);
        assert_eq!(r.read_data(&node).expect("read").len(), 300);
    }

    // -- the ranges the format states ---------------------------------------------------

    /// The stream extension of the set at `set`, as a byte offset.
    fn stream_at(set: usize) -> usize {
        set + DIR_ENTRY_SIZE
    }

    /// Rewrite the 64-bit field at `at` and repair the set checksum at `set`, so a case that
    /// changes one field of a set is testing that field.
    fn patch_u64(bytes: &mut [u8], set: usize, at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        refresh_set_checksum(bytes, set);
    }

    #[test]
    fn a_stream_longer_than_the_whole_heap_is_refused_and_its_length_is_held_to_it() {
        // exFAT has no holes, so a stream's bytes are its allocation and the heap is what
        // bounds it. Without the bound a 64-bit field is an unbounded source of the zeros an
        // unwritten tail reads as: nothing past `ValidDataLength` touches a cluster, so the
        // read is answered entirely out of the number.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 300], meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "F.BIN");
        let stream = stream_at(set);
        patch_u64(&mut bytes, set, stream + 8, 0);
        patch_u64(&mut bytes, set, stream + 24, 8 << 30);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(matches!(err, ReadError::StreamPastHeap { .. }), "{err}");

        // And a lenient read is *bounded*, not merely informed: the length it answers with
        // is the heap's, and a stream of it is that many bytes rather than eight gibibytes.
        let heap = reader(&bytes).layout().heap_bytes();
        assert!(heap < 8 << 30, "the fixture is not evidence otherwise");
        let mut r = lenient(&bytes);
        let node = r.lookup(b"/F.BIN").expect("look up");
        assert_eq!(node.data_length, heap);
        assert_eq!(
            r.read_data_to(&node, std::io::sink()).expect("stream"),
            heap
        );
    }

    #[test]
    fn a_streamed_read_stops_at_the_cap_a_caller_set() {
        // The cap governs what an extraction *writes*, and a stream into a caller's writer
        // is what an extraction's `--cat` is. Nothing accumulates there, so the memory a
        // stream costs says nothing about the bytes it produces.
        let bytes = image();
        let mut r = Reader::open_with(
            Cursor::new(&bytes[..]),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(1024)),
        )
        .expect("open");
        let node = r.lookup(b"/BIG.BIN").expect("look up");
        assert!(matches!(
            r.read_data_to(&node, std::io::sink()),
            Err(ReadError::FileTooLarge { size: 9_000, .. })
        ));
    }

    #[test]
    fn a_directory_is_read_to_its_end_marker_and_not_to_its_declared_length() {
        // The marker is where a directory ends and where every driver stops, so what is
        // behind it is not the directory's content however far the length runs. Without that
        // bound a directory of two entries declaring the rest of the heap costs a full-heap
        // read — once per directory, and the count of them is bounded by the cluster count.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        let stream = stream_at(set);
        let heap = reader(&bytes).layout().heap_bytes();
        let dcim = reader(&bytes).lookup(b"/DCIM").expect("look up").storage;
        let first = dcim.first_cluster().expect("a directory has an allocation");
        let bytes_per_cluster = u64::from(reader(&bytes).layout().bytes_per_cluster);
        // Every cluster from the directory's first to the end of the heap, declared as a
        // consecutive run so there is no chain to repeat and no cycle to catch it.
        let rest = heap - u64::from(first - FIRST_CLUSTER) * bytes_per_cluster;
        bytes[stream + 1] |= SECONDARY_NO_FAT_CHAIN;
        patch_u64(&mut bytes, set, stream + 8, rest);
        patch_u64(&mut bytes, set, stream + 24, rest);

        // The declared length is inside every bound the format states, so nothing refuses it
        // and the traversal itself is what has to be bounded.
        assert!(rest <= heap && rest <= MAX_DIRECTORY_BYTES);
        assert!(
            rest / bytes_per_cluster > 1000,
            "the fixture declares {} clusters, which is not evidence of anything",
            rest / bytes_per_cluster
        );
        assert_eq!(
            reader(&bytes)
                .lookup(b"/DCIM")
                .expect("look up")
                .data_length,
            rest
        );

        // Which clusters were read, said by what the reader would object to. An entry of a
        // critical type nothing recognizes refuses a strict read wherever it is met, so it
        // is a probe that answers "this cluster was read" — placed in the last cluster the
        // declared length covers, and in the marker's own cluster as the control that says
        // the probe works.
        let unknown = |bytes: &mut Vec<u8>, at: usize| bytes[at] = 0x9F;
        let last = FIRST_CLUSTER + reader(&bytes).layout().cluster_count - 1;
        let dcim_at = cluster_at(&bytes, first);
        let slots = usize::try_from(bytes_per_cluster).expect("a cluster") / DIR_ENTRY_SIZE;
        let marker = dcim_at
            + (0..slots)
                .find(|n| bytes[dcim_at + n * DIR_ENTRY_SIZE] == 0)
                .expect("the end marker")
                * DIR_ENTRY_SIZE;

        let mut control = bytes.clone();
        unknown(&mut control, marker + DIR_ENTRY_SIZE);
        let err = root_entries(&control)
            .map(|_| ())
            .and_then(|()| {
                let mut r = reader(&control);
                let node = r.lookup(b"/DCIM")?;
                r.read_dir(&node).map(|_| ())
            })
            .expect_err("the probe is met in the cluster the marker sits in");
        assert!(matches!(err, ReadError::EntriesAfterEnd { .. }), "{err}");

        let last_at = cluster_at(&bytes, last);
        unknown(&mut bytes, last_at);
        let mut r = reader(&bytes);
        let node = r.lookup(b"/DCIM").expect("look up");
        let entries = r
            .read_dir(&node)
            .expect("the read stopped at the marker, so the probe was never met");
        assert_eq!(entries.len(), 3, "and it is still the directory it was");
    }

    #[test]
    fn a_directory_longer_than_the_format_allows_one_is_refused() {
        // The cap is the format's own and the writer is held to it, so the two ends match.
        // It binds only above the 256 mebibytes it states, and a volume with a heap that
        // large is larger than a case here holds in memory — so the heap the bound is asked
        // about is set on the layout rather than formatted, and every other field is the
        // volume's own.
        let bytes = image();
        let mut r = reader(&bytes);
        r.layout.cluster_count = 100_000;
        assert!(r.layout.heap_bytes() > MAX_DIRECTORY_BYTES);

        let err = r
            .holding(|r, met| r.bound_length(MAX_DIRECTORY_BYTES + 1, true, 7, met))
            .expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::DirectoryTooLong { index: 7, .. }),
            "{err}"
        );

        // A lenient read is bounded rather than merely informed, and a file of the same
        // length is not a directory and is not held to a directory's cap.
        r.policy = ReadPolicy::Lenient;
        for (is_dir, bounded) in [
            (true, MAX_DIRECTORY_BYTES),
            (false, MAX_DIRECTORY_BYTES + 1),
        ] {
            assert_eq!(
                r.holding(|r, met| r.bound_length(MAX_DIRECTORY_BYTES + 1, is_dir, 7, met))
                    .expect("a lenient read carries on"),
                bounded
            );
        }
        let passed = r.passed_deviations().findings();
        assert_eq!(passed.len(), 1, "{passed:#?}");
        assert_eq!(passed[0].detail, err.to_string());
    }

    /// A volume holding one 300-byte file, with the byte offsets of that file's entry set and
    /// of the stream extension inside it.
    ///
    /// The two fields that describe where a stream's bytes are — `FirstCluster` and
    /// `DataLength` — both live in that entry, and the constraint between them runs in two
    /// directions, so the fixture is shared and the patch is what each case says.
    fn a_volume_with_one_file() -> (Vec<u8>, usize, usize) {
        let bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 300], meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "F.BIN");
        let stream = stream_at(set);
        (bytes, set, stream)
    }

    #[test]
    fn a_stream_recording_a_length_and_no_first_cluster_is_named_where_it_is_read() {
        // The format states the constraint in both directions, and the directory half was
        // the only one reported: a file claiming nine thousand bytes it has nowhere to keep
        // is inside every bound, and the incoherence surfaced halfway through an extraction
        // rather than at the entry that carries it.
        let (mut bytes, set, stream) = a_volume_with_one_file();
        bytes[stream + 20..stream + 24].copy_from_slice(&0u32.to_le_bytes());
        patch_u64(&mut bytes, set, stream + 8, 9_000);
        patch_u64(&mut bytes, set, stream + 24, 9_000);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(
                err,
                ReadError::StreamWithoutAllocation {
                    declared: 9_000,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(err.anomaly().severity, Severity::Structural);

        // A lenient read hands back the length the entry records, none of which the volume
        // holds, so one such file is named and does not end the read of the rest.
        let mut r = lenient(&bytes);
        let file = r.lookup(b"/F.BIN").expect("look up");
        assert_eq!(r.read_data(&file).expect("a lenient read"), vec![0; 9_000]);
        assert_passed(&r, &err);
    }

    #[test]
    fn a_stream_beginning_at_a_cluster_the_heap_lacks_is_named_where_it_is_read() {
        // In either run shape, one past the heap's last cluster, and the number clusters do not
        // reach down to. The entry is where a strict read stops, and a scan names it once.
        let (fixture, set, stream) = a_volume_with_one_file();
        let past = FIRST_CLUSTER + reader(&fixture).layout().cluster_count;
        for (chained, cluster) in [(false, past), (true, past), (false, 1), (true, 1)] {
            let mut bytes = fixture.clone();
            bytes[stream + 20..stream + 24].copy_from_slice(&cluster.to_le_bytes());
            if chained {
                bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
            }
            refresh_set_checksum(&mut bytes, set);
            let err = root_entries(&bytes).expect_err("a strict read refuses it");
            assert!(
                matches!(err, ReadError::FirstClusterOutOfRange { cluster: c, .. } if c == cluster),
                "{err}"
            );
            let structural: Vec<_> = lenient(&bytes)
                .scan()
                .anomalies()
                .iter()
                .filter(|a| a.severity == Severity::Structural)
                .map(|a| a.detail.clone())
                .collect();
            assert_eq!(structural, [err.to_string()]);
            let mut r = lenient(&bytes);
            let file = r.lookup(b"/F.BIN").expect("look up");
            assert_eq!(r.read_data(&file).expect("a lenient read"), vec![0; 300]);
        }
    }

    #[test]
    fn a_stream_recording_a_first_cluster_and_no_length_is_named_where_it_is_read() {
        // The other half of the same constraint, and the half that hides better: the entry
        // reads back as an ordinary empty file, every bound it passes is one it would pass
        // anyway, and the clusters it holds surface only at the far end of a scan as space in
        // use and reached by nothing — a symptom, three structures away from its cause. The
        // volume still reads, which is what puts this one a severity below its converse.
        let (mut bytes, set, stream) = a_volume_with_one_file();
        patch_u64(&mut bytes, set, stream + 8, 0);
        patch_u64(&mut bytes, set, stream + 24, 0);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::AllocationWithoutLength { .. }),
            "{err}"
        );
        assert_eq!(err.anomaly().severity, Severity::Integrity);
    }

    #[test]
    fn a_directory_whose_length_is_not_whole_clusters_is_named() {
        // The format states a directory's length as the entire size of its allocation, which
        // makes it a multiple of the cluster size on every conformant volume. It is
        // enumerated by the clusters it covers either way, so a length that is not one is
        // neither honoured nor meaningful.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        patch_u64(&mut bytes, set, stream_at(set) + 24, 1);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(
                err,
                ReadError::DirectoryLengthNotClusters { declared: 1, .. }
            ),
            "{err}"
        );
    }

    #[test]
    fn attribute_bits_the_format_reserves_are_named() {
        // Eleven of the sixteen are reserved and zero on a conformant volume, bit 3 among
        // them — which is FAT's volume-label attribute, and is reserved here because exFAT
        // gives the label an entry type of its own.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        let attributes = u16::from_le_bytes([bytes[set + 4], bytes[set + 5]]) | 0xF008;
        bytes[set + 4..set + 6].copy_from_slice(&attributes.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::ReservedAttributes { bits: 0xF008, .. }),
            "{err}"
        );
        // And the five the format defines are not swept up with them.
        assert_eq!(FileAttributes::DEFINED.bits(), 0x0037);
    }

    #[test]
    fn a_stream_with_an_allocation_and_no_allocation_declared_possible_is_named() {
        // The format requires the flag on every stream extension, whether or not the stream
        // currently addresses a cluster — so a clear one beside a first cluster and a length
        // is the entry contradicting itself.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        let stream = stream_at(set);
        assert_ne!(
            bytes[stream + 1] & SECONDARY_ALLOCATION_POSSIBLE,
            0,
            "the writer sets it, which is what makes clearing it the case under test"
        );
        bytes[stream + 1] &= !SECONDARY_ALLOCATION_POSSIBLE;
        refresh_set_checksum(&mut bytes, set);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(err, ReadError::AllocationNotPossible { .. }),
            "{err}"
        );
    }

    #[test]
    fn a_time_the_encoding_does_not_define_is_named_where_the_entry_is_read() {
        // `DosTimestamp::decode` reports the instant the arithmetic reaches and says a scan
        // is what judges it. This is that scan: a day in month 0 reads back as a date the
        // month before January and was never an instant.
        for (offset, field) in [(8usize, "creation time"), (16, "access time")] {
            let mut bytes = image();
            let root = reader(&bytes).layout().first_cluster_of_root;
            let set = set_at(&bytes, root, "DCIM");
            let day_one_of_no_month = 1u32 << 16;
            bytes[set + offset..set + offset + 4]
                .copy_from_slice(&day_one_of_no_month.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
            let err = root_entries(&bytes).expect_err("a strict read refuses it");
            assert!(
                matches!(err, ReadError::MalformedTimestamp { field: f, .. } if f == field),
                "{field}: {err}"
            );
        }

        // A field wholly zero is one never set: what a volume written where no clock ran
        // carries, and what the pinned `fsck.exfat` accepts (observed). A strict read goes
        // on, and a scan remarks on it.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        bytes[set + 16..set + 20].copy_from_slice(&0u32.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);
        root_entries(&bytes).expect("a field never set stops no read");
        let report = lenient(&bytes).scan();
        let said: Vec<&Anomaly> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.ends_with("is zero, which records no time"))
            .collect();
        assert_eq!(said.len(), 1, "{}", report.to_report().to_table());
        assert_eq!(said[0].severity, Severity::Cosmetic);
        assert!(said[0].detail.contains("access time"), "{}", said[0].detail);

        // And the hundredths byte, whose range the format states as 0 to 199 — a value of
        // 255 would move the instant 2.55 seconds by a field that cannot hold that value.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        bytes[set + 20] = 255;
        refresh_set_checksum(&mut bytes, set);
        let err = root_entries(&bytes).expect_err("a strict read refuses it");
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
    }

    #[test]
    fn a_set_carrying_a_name_entry_its_name_does_not_reach_is_named() {
        // The secondary count is defined as one plus the entries the name occupies. The
        // mirror case — a set that ends before its name does — was reported and this one was
        // not, which is one direction of one comparison.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "DCIM");
        assert_eq!(bytes[set + 1], 2, "a file entry, a stream and one name");
        // A second name entry behind the first, with the count raised to match so the set is
        // complete and only its length is wrong.
        bytes[set + 1] = 3;
        let third = set + 3 * DIR_ENTRY_SIZE;
        let mut extra = [0u8; DIR_ENTRY_SIZE];
        FileNameEntry::new(&[0x0041])
            .write_to(&mut extra)
            .expect("write");
        bytes[third..third + DIR_ENTRY_SIZE].copy_from_slice(&extra);
        refresh_set_checksum(&mut bytes, set);

        let err = root_entries(&bytes).expect_err("a strict read refuses it");
        assert!(
            matches!(
                err,
                ReadError::ExcessNameEntries {
                    want: 1,
                    have: 2,
                    ..
                }
            ),
            "{err}"
        );
        // The name is still the one `NameLength` states, since no implementation reads past
        // it — so a lenient read enumerates the directory unchanged.
        assert!(
            root_entries_lenient(&bytes)
                .iter()
                .any(|e| e.name == b"DCIM")
        );
    }

    // -- what a volume must carry -------------------------------------------------------

    #[test]
    fn a_volume_recording_two_allocation_tables_is_refused_by_name_under_either_policy() {
        // The transaction-safe variant. Which of the two tables is live is a flag rather than
        // a convention, so there is no lenient reading of one — only a coin toss dressed as
        // an answer.
        let mut bytes = image();
        bytes[110] = 2;
        refresh_boot_checksum(&mut bytes, 0);
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let err = open_err(&bytes, policy);
            assert!(matches!(err, ReadError::TexFat), "{policy:?}: {err}");
        }

        assert!(matches!(
            TreeError::from(ReadError::TexFat),
            TreeError::Unsupported { .. }
        ));

        // A count the format does not define at all is refused as that rather than as TexFAT,
        // and it is a malformed volume rather than a variant this reader does not follow.
        for count in [0u8, 3, 255] {
            let mut bytes = image();
            bytes[110] = count;
            refresh_boot_checksum(&mut bytes, 0);
            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(matches!(err, ReadError::FatCount { .. }), "{count}: {err}");
            assert!(
                matches!(TreeError::from(err), TreeError::Malformed { .. }),
                "{count}"
            );
        }
    }

    #[test]
    fn a_volume_whose_root_names_no_bitmap_or_no_table_is_refused_strictly_and_read_leniently() {
        // Both are found by reading the root directory and nowhere else, and a volume without
        // them is one nothing can allocate in or whose names fold in a way nothing says. A
        // strict open refuses it. The tree needs neither, so a lenient open reads it and says
        // what the volume is without.
        for entry_type in [EntryType::ALLOCATION_BITMAP, EntryType::UPCASE_TABLE] {
            let mut bytes = image();
            let root = reader(&bytes).layout().first_cluster_of_root;
            let at = cluster_at(&bytes, root);
            let slot = (0..8)
                .map(|n| at + n * DIR_ENTRY_SIZE)
                .find(|at| bytes[*at] == entry_type.0)
                .expect("the describing entry");
            // Its in-use bit cleared, which is a slot a reader steps over.
            bytes[slot] = entry_type.cleared().0;
            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(
                matches!(err, ReadError::MissingResident { .. }),
                "{entry_type:?}: {err}"
            );
            let mut r = lenient(&bytes);
            assert_eq!(lenient_paths(&bytes), paths(&image()));
            let file = r
                .lookup(b"/big.bin")
                .expect("a name folds by its ASCII letters");
            assert_eq!(r.read_data(&file).expect("read"), vec![0x5a; 9_000]);
            let structural: Vec<_> = r
                .scan()
                .anomalies()
                .iter()
                .filter(|a| a.severity >= Severity::Integrity)
                .map(|a| a.detail.clone())
                .collect();
            assert_eq!(structural, [err.to_string()]);
            // What is free is the bitmap's to say, and there is none to ask.
            assert_eq!(
                r.usage().is_err(),
                entry_type == EntryType::ALLOCATION_BITMAP
            );
        }
    }

    #[test]
    fn a_root_whose_chain_breaks_holds_what_is_before_the_break() {
        // A root of two clusters, whose first link is made one no chain holds, one back to
        // itself, and the entry of a cluster the source ends before. A strict open refuses each.
        // A lenient one reads the names the first cluster holds, as it does of any directory,
        // and a scan says the fault once.
        let mut source = TreeBuilder::new();
        for n in 0..12 {
            source = source.file(format!("/NAME{n:02}.TXT").into_bytes(), b"x", meta(0o644));
        }
        let fixture = small_clusters(source);
        let root = reader(&fixture).layout().first_cluster_of_root;
        assert!(
            reader(&fixture).root_bytes >= 1024,
            "the fixture's root spans clusters"
        );
        for value in [0, root] {
            let mut bytes = fixture.clone();
            link(&mut bytes, root, value);
            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(
                matches!(
                    err,
                    ReadError::BadChainEntry { .. } | ReadError::ChainTooLong { .. }
                ),
                "{err}"
            );
            let names = lenient_paths(&bytes);
            assert!((1..12).contains(&names.len()), "{}", names.len());
            let report = lenient(&bytes).scan();
            let said = report
                .anomalies()
                .iter()
                .filter(|a| a.severity == Severity::Structural)
                .map(|a| a.detail.clone())
                .collect::<Vec<_>>();
            let table = report.to_report().to_table();
            assert_eq!(
                said.iter().filter(|d| **d == err.to_string()).count(),
                1,
                "{table}"
            );
            assert!(!table.contains("a chain that loops"), "{table}");
        }
    }

    #[test]
    fn a_source_ending_anywhere_is_read_to_its_end_and_never_fails_as_the_source() {
        // A volume cut at every sector it has anything in, and at a byte inside one. What is
        // left opens leniently, and a strict open refuses it, at the cut or at a sector before
        // it the open needs; a lenient read hands back every file at its length, and says it
        // read past the source's end.
        let mut whole = small_clusters(tree());
        // One file chained, so its place past the first cluster is the table's to say.
        let big = set_at(
            &whole,
            reader(&whole).layout().first_cluster_of_root,
            "BIG.BIN",
        );
        let first = u32::from_le_bytes(whole[big + 52..big + 56].try_into().expect("four"));
        for n in 0..9_000u32.div_ceil(512) {
            let next = if (n + 1) * 512 >= 9_000 {
                END_OF_CHAIN
            } else {
                first + n + 1
            };
            link(&mut whole, first + n, next);
        }
        chain_stream(&mut whole, big, 9_000);
        let contents = |r: &mut Reader<Cursor<&[u8]>>| {
            let mut out = Vec::new();
            r.walk_with::<ReadError>(|r, entry| {
                let data = r.read_data(&entry.node)?;
                if !entry.node.is_dir() {
                    assert_eq!(data.len() as u64, entry.node.data_length);
                }
                // A window reads what the whole read has there, wherever in a sector it begins.
                for at in (0..data.len()).step_by(777) {
                    let mut window = [0xA5; 100];
                    let got = r.read_into(&entry.node, at as u64, &mut window)?;
                    assert_eq!(window[..got], data[at..data.len().min(at + 100)]);
                }
                out.push((entry.path, data));
                Ok(())
            })
            .map(|()| out)
        };
        let tree = contents(&mut reader(&whole)).expect("the whole volume");
        let used = whole.iter().rposition(|&b| b != 0).expect("bytes") + 1;
        let (mut refused, mut differed) = (0, 0);
        for cut in (512..used + 512).step_by(512).flat_map(|at| [at, at + 7]) {
            let bytes = &whole[..cut];
            match Reader::open(Cursor::new(bytes)).map(drop) {
                Err(ReadError::SourceEnds { sector, .. }) => {
                    refused += 1;
                    assert!(sector as usize >= cut / 512, "cut at {cut}");
                }
                Err(ReadError::SourceTooShort { held, .. }) => {
                    refused += 1;
                    assert_eq!(held as usize, cut / 512, "cut at {cut}");
                }
                other => panic!("cut at {cut}: {other:?}"),
            }
            let mut r = lenient(bytes);
            let read = contents(&mut r).expect("a lenient read");
            assert!(!r.passed_deviations().is_empty(), "cut at {cut}");
            if read != tree {
                differed += 1;
            }
            let report = lenient(bytes).scan();
            assert_eq!(report.worst_severity(), Some(Severity::Structural));
            assert!(report.source_failures().is_empty());
            assert!(
                report
                    .anomalies()
                    .iter()
                    .all(|a| !a.detail.contains("% in use")),
                "cut at {cut}: a fullness judged by a bitmap that was not read"
            );
            let mut said: Vec<_> = report.anomalies().iter().map(|a| &a.detail).collect();
            assert!(said.iter().all(|d| !d.contains("i/o error")), "{said:#?}");
            said.sort();
            assert!(
                said.windows(2).all(|pair| pair[0] != pair[1]),
                "cut at {cut}: {said:#?}"
            );
        }
        assert!(refused > 100 && differed > 100, "{refused} {differed}");
    }

    #[test]
    fn the_bitmaps_place_is_followed_once_however_its_clusters_are_asked_about() {
        // A bitmap of thirty-one clusters, one of them moved to the heap's end, so its chain is
        // three runs and the table entries of it are sectors apart. Asked about the first
        // cluster and the last in turn, with a chained stream followed between, it answers as
        // its chain places it and reads no table entry for it after the first question.
        let options = FormatOptions::new(0x1234_5678).plan(
            crate::exfat::PlanRequest::new(0).cluster_size(crate::exfat::ClusterSize::Bytes(512)),
        );
        let mut bytes = format(tree(), VOLUME, options)
            .expect("format")
            .into_bytes();
        let layout = *reader(&bytes).layout();
        let clusters = layout.bitmap_bytes.div_ceil(512);
        assert_eq!(clusters, 31, "{layout:?}");
        let spare = spare_cluster(&bytes);
        relocate(&mut bytes, layout.bitmap_cluster, 16, spare);
        let want: Vec<u32> = (0..clusters as u32)
            .map(|n| chain_at(&bytes, layout.bitmap_cluster, n))
            .collect();
        assert!(want.contains(&spare));

        let (source, reads) = crate::io::Counting::new(bytes);
        let mut r = Reader::open(source).expect("open");
        for (index, want) in want.iter().enumerate().rev() {
            assert_eq!(r.bitmap_cluster(index as u64).expect("a cluster"), *want);
        }
        assert_eq!(r.bitmap_chain.as_ref().expect("resolved").runs.len(), 3);
        let table = u64::from(layout.fat_offset) * 512..u64::from(layout.cluster_heap_offset) * 512;
        let before = reads.borrow().len();
        let last = FIRST_CLUSTER + layout.cluster_count - 1;
        for _ in 0..50 {
            assert_eq!(r.is_allocated(FIRST_CLUSTER).expect("a bit"), Some(true));
            r.chain_cluster(layout.first_cluster_of_root, 0)
                .expect("a chain");
            assert_eq!(r.is_allocated(last).expect("a bit"), Some(true));
        }
        let asked = reads.borrow()[before..]
            .iter()
            .filter(|(at, _)| table.contains(at))
            .count();
        assert_eq!(asked, 0, "table reads for the bitmap's place");
    }

    #[test]
    fn a_directorys_written_length_past_its_length_is_the_contradiction_a_files_is() {
        // Observed of the pinned `fsck.exfat`: short of the length it accepts the directory and
        // reads it whole, and past it calls the volume corrupted.
        let fixture = image();
        let root = reader(&fixture).layout().first_cluster_of_root;
        let set = set_at(&fixture, root, "DCIM");
        let stream = stream_at(set);
        let length = u64::from_le_bytes(fixture[stream + 24..stream + 32].try_into().expect("8"));
        for (valid, severity) in [
            (length / 2, Severity::Conformance),
            (length + 512, Severity::Structural),
        ] {
            let mut bytes = fixture.clone();
            bytes[stream + 8..stream + 16].copy_from_slice(&valid.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
            let err = root_entries(&bytes).expect_err("a strict read refuses it");
            assert_eq!(err.anomaly().severity, severity, "{err}");
            let report = lenient(&bytes).scan();
            assert_eq!(report.worst_severity(), Some(severity));
            assert_eq!(
                report.anomalies().len(),
                1,
                "{}",
                report.to_report().to_table()
            );
            assert_eq!(lenient_paths(&bytes), paths(&fixture));
        }
    }

    #[test]
    fn a_reserved_entry_of_the_table_holding_another_value_is_reported() {
        let at = |index| {
            reader(&image())
                .layout()
                .fat_entry_byte(index)
                .expect("an entry")
        };
        for (index, expected) in [(0, FAT_ENTRY_MEDIA), (1, FAT_ENTRY_RESERVED)] {
            let mut bytes = image();
            let at = at(index) as usize;
            bytes[at..at + 4].copy_from_slice(&(expected ^ 1).to_le_bytes());
            let report = reader(&bytes).scan();
            let said: Vec<_> = report.anomalies().iter().map(|a| &a.detail).collect();
            let fault = ReadError::BadReservedEntry {
                index,
                found: expected ^ 1,
                expected,
            };
            assert_eq!(said, [&fault.to_string()]);
        }
    }

    #[test]
    fn a_flag_naming_a_table_the_volume_lacks_is_reported() {
        let mut bytes = image();
        bytes[106] |= VOLUME_FLAG_ACTIVE_FAT as u8;
        let report = reader(&bytes).scan();
        assert_eq!(report.anomalies().len(), 1);
        assert_eq!(
            report.anomalies()[0].detail,
            ReadError::ActiveTableAbsent.to_string()
        );
        assert_eq!(report.worst_severity(), Some(Severity::Cosmetic));
        assert_eq!(paths(&bytes), paths(&image()));
    }

    #[test]
    fn a_unit_after_a_names_last_is_where_the_name_and_its_length_disagree() {
        // `READY.TXT` is nine units of the fifteen its entry holds. The unit after them is
        // where the pinned `fsck.exfat` ends the name, so one there makes it call the volume
        // corrupted, and one past that it passes over (observed).
        let fixture = image_of(TreeBuilder::new().file(b"/READY.TXT".to_vec(), b"x", meta(0o644)));
        let set = set_at(
            &fixture,
            reader(&fixture).layout().first_cluster_of_root,
            "READY.TXT",
        );
        let with_unit = |at: usize| {
            let mut bytes = fixture.clone();
            let slot = set + 2 * DIR_ENTRY_SIZE + 2 + 2 * at;
            bytes[slot..slot + 2].copy_from_slice(&u16::from(b'X').to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
            bytes
        };
        let runs_on = with_unit(9);
        assert!(matches!(
            root_entries(&runs_on),
            Err(ReadError::NameRunsOn {
                length: 9,
                unit: 0x58,
                ..
            })
        ));
        assert_eq!(lenient(&runs_on).scan().anomalies().len(), 1);
        assert_eq!(root_entries_lenient(&runs_on)[0].name, b"READY.TXT");
        assert!(reader(&with_unit(10)).scan().is_clean());
    }

    #[test]
    fn a_slot_whose_in_use_bit_is_clear_is_stepped_over_rather_than_read_as_the_end() {
        // Not an edge case: the second slot of every formatted volume's root directory is a
        // volume GUID entry reserved by clearing its in-use bit, with the bitmap and the
        // up-case table behind it. A reader that stopped there would find neither, on a
        // conformant volume, silently — which is why the case above passes at all.
        let bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let at = cluster_at(&bytes, root);
        let guid = at + DIR_ENTRY_SIZE;
        assert_eq!(bytes[guid], EntryType::VOLUME_GUID.cleared().0);
        assert!(!EntryType(bytes[guid]).is_end_of_directory());
        assert!(!paths(&bytes).is_empty());
    }

    // -- negative controls, each watched failing ----------------------------------------

    #[test]
    fn a_damaged_boot_region_checksum_is_named_and_the_main_region_is_still_preferred() {
        // Every geometry field a reader depends on is inside the checksum, so a mismatch says
        // those bytes have changed since a formatter wrote them.
        let mut bytes = image();
        bytes[64] ^= 0x01; // PartitionOffset, inside the checksum and read by nothing
        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(
            matches!(err, ReadError::BootChecksumMismatch { sector: 0, .. }),
            "{err}"
        );
        let anomaly = err.anomaly();
        assert_eq!(anomaly.severity, Severity::Integrity);
        assert_eq!(anomaly.category, Category::BootRegion);

        // Leniently the volume still opens, through the main region rather than the backup —
        // which is what every driver does, so a reader that fell back would open a volume
        // under a geometry nothing else uses.
        let r = lenient(&bytes);
        assert_eq!(r.boot_sector().partition_offset, bytes_u64(&bytes, 64));
    }

    #[test]
    fn how_many_findings_a_report_may_hold_does_not_decide_whether_a_volume_opens() {
        // The cap is on what a scan reports. A strict open refuses what it refuses whatever the
        // cap, with the same error, and a lenient one opens and reports as many as it may.
        let mut checksum = image();
        checksum[64] ^= 0x01;
        // A second up-case table in the root directory, which an open meets reading it.
        let mut duplicate = image();
        let root = cluster_at(
            &duplicate,
            reader(&duplicate).layout().first_cluster_of_root,
        );
        let slots = reader(&duplicate).layout().bytes_per_cluster as usize / DIR_ENTRY_SIZE;
        let at = |n: usize| root + n * DIR_ENTRY_SIZE;
        let upcase = (0..slots)
            .find(|n| duplicate[at(*n)] == EntryType::UPCASE_TABLE.0)
            .expect("the up-case table's entry");
        let end = (0..slots)
            .find(|n| duplicate[at(*n)] == 0)
            .expect("a free slot");
        duplicate.copy_within(at(upcase)..at(upcase + 1), at(end));

        for (what, bytes) in [("a checksum", &checksum), ("a duplicate", &duplicate)] {
            let strict = open_err(bytes, ReadPolicy::Strict);
            for cap in [0, 1, 2, usize::MAX] {
                let options = OpenOptions::new().limits(Limits::new().max_findings(cap));
                let Err(err) = Reader::open_with(Cursor::new(&bytes[..]), &options) else {
                    panic!("{what}: a strict open accepted it at a cap of {cap}");
                };
                assert_eq!(err, strict, "{what}, a cap of {cap}");

                let options = options.policy(ReadPolicy::Lenient);
                let Ok(mut r) = Reader::open_with(Cursor::new(&bytes[..]), &options) else {
                    panic!("{what}: a lenient open refused it at a cap of {cap}");
                };
                let report = r.scan();
                assert!(report.anomalies().len() <= cap, "{what}, a cap of {cap}");
                assert_eq!(report.anomalies().is_empty(), cap == 0, "{what}");
                assert!(cap > 0 || report.is_truncated(), "{what}");
                // Opened leniently, it is read through what it holds whatever the cap.
                assert!(!r.walk().expect("a lenient walk").is_empty(), "{what}");
            }
        }
    }

    #[test]
    fn a_backup_region_describing_a_different_volume_is_named() {
        let mut bytes = image();
        let sector = reader(&bytes).layout().bytes_per_sector as usize;
        let backup = 12 * sector;
        bytes[backup + 100..backup + 104].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        refresh_boot_checksum(&mut bytes, 12);

        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(
            matches!(err, ReadError::BackupBootRegionDiffers { .. }),
            "{err}"
        );
        assert!(err.to_string().contains("VolumeSerialNumber"), "{err}");
        assert_eq!(err.anomaly().severity, Severity::Conformance);
    }

    #[test]
    fn the_two_fields_a_driver_rewrites_are_not_held_against_the_backup() {
        // The trap a byte comparison walks into. A mounted driver marks the volume dirty and
        // updates how full it is in the *main* region alone, so comparing the regions byte for
        // byte would report every volume that has ever been written to.
        let mut bytes = image();
        bytes[106] = 0x02; // VolumeDirty, outside the checksum
        bytes[112] = 99; // PercentInUse, likewise
        let r = lenient(&bytes);
        assert!(r.volume_dirty());
        let report = r.boot_sector().volume_flags;
        assert_eq!(report & 0x0002, 0x0002);
        assert!(
            !scan_of(&bytes)
                .iter()
                .any(|a| a.detail.contains("does not describe the same volume")),
            "a driver's own two fields are not a backup that has drifted",
        );
    }

    #[test]
    fn a_volume_a_driver_left_open_is_a_remark_and_not_a_refusal() {
        // The carve-out the strict line needs. This crate's writer never produces a dirty
        // volume because it never mounts one, so the literal rule would refuse a card someone
        // pulled out of a reader — the most common image a consumer has.
        let mut bytes = image();
        bytes[106] = 0x02;
        let mut r = Reader::open(Cursor::new(&bytes)).expect("a strict read accepts it");
        assert!(r.volume_dirty());
        assert!(!r.media_failure());
        assert!(!r.scan().has_fatal(ReadPolicy::Strict));
        let found = scan_of(&bytes)
            .into_iter()
            .find(|f| f.detail.contains("not cleanly unmounted"))
            .expect("the state is reported");
        assert_eq!(found.severity, Severity::Cosmetic);
        // The message says what the bit means rather than which field held it: the two
        // readings send a caller to different places.
        assert!(!found.detail.contains("VolumeFlags"), "{}", found.detail);

        let mut bytes = image();
        bytes[106] = 0x04;
        let r = Reader::open(Cursor::new(&bytes)).expect("a strict read accepts it");
        assert!(r.media_failure());
    }

    #[test]
    fn a_major_revision_this_reader_does_not_implement_is_refused_and_a_minor_one_is_a_remark() {
        // The format states the major half as a `shall`: an implementation mounts revision 1
        // and no other, because a major revision is how it says the structures behind the
        // boot sector are not the ones a reader knows. Comparing the two boot regions against
        // each other reads as coverage and is not — both copies agreeing on a revision
        // nothing here implements is the case that matters, so both are written.
        for revision in [0x0200u16, 0xFFFF] {
            let mut bytes = image();
            for region in [0u64, BOOT_REGION_SECTORS] {
                let at = region as usize * 512;
                bytes[at + 104..at + 106].copy_from_slice(&revision.to_le_bytes());
                refresh_boot_checksum(&mut bytes, region);
            }
            for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
                let err = open_err(&bytes, policy);
                assert!(
                    matches!(err, ReadError::BadBootSector { .. }),
                    "{revision:#06x} under {policy:?}: {err}"
                );
                assert!(err.to_string().contains("revision"), "{err}");
            }
            // The classifier answers with the reader, since both judge the boot sector
            // through one function.
            assert!(
                crate::detect(Cursor::new(&bytes)).is_err(),
                "{revision:#06x}"
            );
        }

        // A minor revision is the weaker case: the format asks an implementation to honour
        // one, so every structure is still the one this reader knows and the volume opens.
        let mut bytes = image();
        for region in [0u64, BOOT_REGION_SECTORS] {
            let at = region as usize * 512;
            bytes[at + 104..at + 106].copy_from_slice(&0x0103u16.to_le_bytes());
            refresh_boot_checksum(&mut bytes, region);
        }
        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(
            matches!(err, ReadError::UnknownMinorRevision { minor: 3 }),
            "{err}"
        );
        let found = scan_of(&bytes)
            .into_iter()
            .find(|f| f.detail.contains("minor revision"))
            .expect("the revision is reported");
        assert_eq!(found.severity, Severity::Conformance);
    }

    #[test]
    fn an_extended_boot_sector_missing_its_signature_is_named() {
        // The region's checksum covers whatever is in the sector and says nothing about what
        // it should be, so a region with its eight signatures wiped and a checksum that
        // agrees with its bytes is self-consistent and still not the region the format
        // defines. The accessor for the check existed and the check did not.
        for region in [0u64, BOOT_REGION_SECTORS] {
            let mut bytes = image();
            let at = (region as usize + 1) * 512;
            bytes[at + 508..at + 512].copy_from_slice(&0u32.to_le_bytes());
            refresh_boot_checksum(&mut bytes, region);
            let err = open_err(&bytes, ReadPolicy::Strict);
            assert!(
                matches!(
                    err,
                    ReadError::BadExtendedBootSignature {
                        sector,
                        found: 0,
                        expected: EXTENDED_BOOT_SIGNATURE,
                    } if sector == region + 1
                ),
                "region {region}: {err}"
            );
        }

        // One report per region, however many of its eight sectors are wiped: eight sectors
        // zeroed together are one fact about the region, and a scan that spent eight findings
        // on it would have that much less room for the rest of the volume.
        let mut bytes = image();
        for sector in 1..=EXTENDED_BOOT_SECTORS as usize {
            let at = sector * 512;
            bytes[at + 508..at + 512].copy_from_slice(&0u32.to_le_bytes());
        }
        refresh_boot_checksum(&mut bytes, 0);
        let named: Vec<_> = scan_of(&bytes)
            .into_iter()
            .filter(|f| f.detail.contains("extended boot sector"))
            .collect();
        assert_eq!(named.len(), 1, "{named:#?}");
        assert_eq!(named[0].severity, Severity::Conformance);
    }

    #[test]
    fn every_file_a_lenient_read_goes_past_a_fault_in_counts_in_the_account() {
        // Two streams with no first cluster and one length share every field a fault names,
        // and so do two that share a first cluster and a length. Each is still a file read past
        // damage, and so is a file read a second time.
        let mut source = TreeBuilder::new();
        for i in 0..4 {
            source = source.file(format!("/N{i}").into_bytes(), b"x", meta(0o644));
        }
        let mut bytes = image_of(source);
        let layout = *reader(&bytes).layout();
        let root = layout.first_cluster_of_root;
        let sets: Vec<usize> = (0..4)
            .map(|i| set_at(&bytes, root, &format!("N{i}")))
            .collect();
        for &set in &sets[..2] {
            let stream = stream_at(set);
            bytes[stream + 20..stream + 24].copy_from_slice(&0u32.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
        }
        let shared_stream = stream_at(sets[2]);
        let shared = u32::from_le_bytes(
            bytes[shared_stream + 20..shared_stream + 24]
                .try_into()
                .unwrap(),
        );
        let entry = layout
            .fat_entry_byte(shared)
            .expect("an entry for the shared cluster") as usize;
        bytes[entry..entry + 4].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        let past_one_cluster = 3 * u64::from(layout.bytes_per_cluster);
        for &set in &sets[2..] {
            let stream = stream_at(set);
            bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
            bytes[stream + 20..stream + 24].copy_from_slice(&shared.to_le_bytes());
            bytes[stream + 8..stream + 16].copy_from_slice(&past_one_cluster.to_le_bytes());
            bytes[stream + 24..stream + 32].copy_from_slice(&past_one_cluster.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
        }

        let mut r = lenient(&bytes);
        for name in ["N0", "N1", "N2", "N3", "N0"] {
            let node = r.lookup(format!("/{name}").as_bytes()).expect("lookup");
            assert!(
                crate::tree::write_content(&mut r, &node, node.data_length, &mut Vec::new())
                    .expect("a lenient read")
                    .read_past,
                "{name} was read past damage and the account did not move"
            );
        }
        // The contents met two faults, one for the two streams with no first cluster and one
        // for the two over one chain: the account holds a fault once however many files meet
        // it.
        let passed = r.passed_deviations().findings();
        let contents = passed
            .iter()
            .filter(|f| f.detail.contains("its entry records"))
            .count();
        assert_eq!(contents, 2, "{passed:#?}");
    }

    #[test]
    fn a_chain_reaching_a_cluster_the_table_marks_bad_is_named_as_that() {
        // A bad cluster is a number the format sets aside so that nothing allocates it, so a
        // chain reaching one is a chain into storage a driver was told to leave alone rather
        // than a cluster number that happens to be too high. The range test would refuse it
        // either way; what the constant buys is a reader that says which.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 9_000], meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "F.BIN");
        let stream = stream_at(set);
        // Chained rather than consecutive, so the table is consulted at all.
        bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
        refresh_set_checksum(&mut bytes, set);
        let first = u32::from_le_bytes([
            bytes[stream + 20],
            bytes[stream + 21],
            bytes[stream + 22],
            bytes[stream + 23],
        ]);
        let entry = reader(&bytes)
            .layout()
            .fat_entry_byte(first)
            .expect("an entry for the first cluster") as usize;
        bytes[entry..entry + 4].copy_from_slice(&BAD_CLUSTER.to_le_bytes());

        let mut r = reader(&bytes);
        let node = r.lookup(b"/F.BIN").expect("look up");
        let err = r
            .read_data(&node)
            .map(|data| data.len())
            .expect_err("the chain runs into the mark");
        assert!(
            matches!(err, ReadError::BadClusterInChain { cluster } if cluster == BAD_CLUSTER),
            "{err}"
        );

        // A lenient read hands back the length the entry records: the first cluster's bytes,
        // and zeros for what the chain does not reach, said once for the file.
        let mut r = lenient(&bytes);
        let data = r.read_data(&node).expect("a lenient read");
        let held = r.layout().bytes_per_cluster as usize;
        assert_eq!(data.len(), 9_000);
        assert!(data[..held].iter().all(|&b| b == 0x5a));
        assert!(data[held..].iter().all(|&b| b == 0));
        assert_passed(&r, &err);
        assert_eq!(r.passed_deviations().findings().len(), 1);
    }

    #[test]
    fn a_percentage_the_field_cannot_hold_is_a_different_remark_from_a_stale_one() {
        // The field is a percentage, 0 through 100, or 255 for "not known", and it sits
        // outside the boot region's checksum precisely so a driver can keep it current. So a
        // stale value is a number nobody was obliged to update, and a value between the two
        // is a byte that was never a percentage — which is a different thing to be told.
        let mut bytes = image();
        bytes[112] = 200;
        let found = scan_of(&bytes)
            .into_iter()
            .find(|f| f.detail.contains("PercentInUse"))
            .expect("the value is reported");
        assert_eq!(found.severity, Severity::Conformance);
        assert!(!found.detail.contains("200%"), "{}", found.detail);

        // A percentage that is merely out of date says how full the volume is instead.
        let mut bytes = image();
        bytes[112] = 99;
        let found = scan_of(&bytes)
            .into_iter()
            .find(|f| f.detail.contains("99% in use"))
            .expect("the staleness is reported");
        assert_eq!(found.severity, Severity::Cosmetic);

        // And "not known" is neither.
        let mut bytes = image();
        bytes[112] = PERCENT_IN_USE_UNKNOWN;
        assert!(
            !scan_of(&bytes)
                .iter()
                .any(|f| f.detail.contains("PercentInUse") || f.detail.contains("in use and")),
            "the format's own value for an unmeasured volume is not a deviation"
        );
    }

    #[test]
    fn an_up_case_table_that_is_not_the_mapping_its_entry_advertises_is_named() {
        let mut bytes = image();
        let table = cluster_at(&bytes, reader(&bytes).layout().upcase_cluster);
        bytes[table + 200] ^= 0xff;
        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(
            matches!(err, ReadError::UpcaseChecksumMismatch { .. }),
            "{err}"
        );
        assert_eq!(err.anomaly().severity, Severity::Integrity);
        assert_eq!(err.anomaly().category, Category::UpcaseTable);
        // Leniently the volume opens and folds through the table as it stands, because those
        // bytes are still the volume's own statement about how its names compare.
        assert!(lenient(&bytes).upcase().folded_units() > 0);
    }

    #[test]
    fn a_damaged_entry_set_checksum_is_named() {
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "BIG.BIN");
        // The attribute word, which is inside the set and outside the two bytes the checksum
        // steps over.
        bytes[set + 4] ^= 0x01;
        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(
            matches!(err, ReadError::SetChecksumMismatch { .. }),
            "{err}"
        );
        assert_eq!(err.anomaly().severity, Severity::Integrity);
    }

    #[test]
    fn a_name_hash_no_name_produces_is_named_where_no_checksum_covers_it() {
        // The failure a reader is uniquely placed to name: the set's own checksum is
        // satisfied by a hash and a name that disagree, so nothing but recomputing the hash
        // finds it — and a driver that trusts the field never sees the file.
        let mut bytes = image();
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "BIG.BIN");
        let stream = set + DIR_ENTRY_SIZE;
        let was = u16::from_le_bytes(bytes[stream + 4..stream + 6].try_into().unwrap());
        bytes[stream + 4..stream + 6].copy_from_slice(&(was ^ 0x0001).to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(matches!(err, ReadError::NameHashMismatch { .. }), "{err}");
        assert_eq!(err.anomaly().severity, Severity::Integrity);
    }

    #[test]
    fn a_name_no_directory_can_hold_is_refused_where_the_reader_resolves_it() {
        // Nothing about the field a name arrives in rules these out: an exFAT name is UTF-16
        // and may spell anything, so the refusal is the reader's.
        for name in ["..", ".", "a/b", "a\u{0}b"] {
            let mut bytes = image_of(TreeBuilder::new().file(b"/XX".to_vec(), b"x", meta(0o644)));
            let root = reader(&bytes).layout().first_cluster_of_root;
            let set = set_at(&bytes, root, "XX");
            let stream = set + DIR_ENTRY_SIZE;
            let units: Vec<u16> = name.encode_utf16().collect();
            bytes[stream + 3] = units.len() as u8;
            let hash = name_hash(&UpcaseTable::recommended().fold(&units));
            bytes[stream + 4..stream + 6].copy_from_slice(&hash.to_le_bytes());
            let name_entry = set + 2 * DIR_ENTRY_SIZE;
            bytes[name_entry + 2..name_entry + DIR_ENTRY_SIZE].fill(0);
            for (n, unit) in units.iter().enumerate() {
                let at = name_entry + 2 + n * 2;
                bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            refresh_set_checksum(&mut bytes, set);

            let err = root_entries(&bytes).expect_err("a strict read refuses");
            assert!(
                matches!(err, ReadError::HostileName { .. }),
                "{name:?}: {err}"
            );
            assert_eq!(err.anomaly().severity, Severity::Structural);
            // And it is never handed back, whatever the policy: a path built by joining it
            // onto its directory's would leave the tree.
            let names = root_entries_lenient(&bytes);
            assert!(names.is_empty(), "{name:?}: the name was handed back");
        }
    }

    #[test]
    fn an_entry_set_that_ends_before_it_said_it_would_is_named() {
        let mut bytes = image_of(TreeBuilder::new().file(b"/XX".to_vec(), b"x", meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "XX");
        // One more entry than the set has, so the terminator behind it ends the set short.
        bytes[set + 1] += 1;
        refresh_set_checksum(&mut bytes, set);
        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(matches!(err, ReadError::IncompleteEntrySet { .. }), "{err}");
        assert_eq!(err.anomaly().severity, Severity::Structural);
    }

    #[test]
    fn an_entry_continuing_a_set_no_entry_opened_is_named() {
        let mut bytes = image_of(TreeBuilder::new());
        let root = reader(&bytes).layout().first_cluster_of_root;
        let at = cluster_at(&bytes, root);
        // The first free slot behind the four a format writes.
        let slot = at + 4 * DIR_ENTRY_SIZE;
        bytes[slot] = EntryType::FILE_NAME.0;
        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(
            matches!(err, ReadError::StraySecondaryEntry { .. }),
            "{err}"
        );
    }

    #[test]
    fn an_entry_of_a_critical_type_this_reader_does_not_know_is_named_and_a_benign_one_is_not() {
        // The type byte says whether an implementation that does not know an entry may carry
        // on, and this reader takes the format at its word in both directions.
        let root = {
            let bytes = image_of(TreeBuilder::new());
            reader(&bytes).layout().first_cluster_of_root
        };
        let mut bytes = image_of(TreeBuilder::new());
        let at = cluster_at(&bytes, root);
        bytes[at + 4 * DIR_ENTRY_SIZE] = 0x9F; // in use, primary, critical, code 31
        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(
            matches!(err, ReadError::UnknownCriticalEntry { .. }),
            "{err}"
        );
        assert_eq!(err.anomaly().severity, Severity::Conformance);

        let mut bytes = image_of(TreeBuilder::new());
        bytes[at + 4 * DIR_ENTRY_SIZE] = 0xBF; // in use, primary, benign, code 31
        refresh_set_checksum(&mut bytes, at + 4 * DIR_ENTRY_SIZE);
        assert!(
            root_entries(&bytes).is_ok(),
            "a benign entry is carried through rather than refused",
        );
    }

    /// The byte offset of `cluster`'s entry in the allocation table.
    fn table_at(bytes: &[u8], cluster: u32) -> usize {
        let layout = *reader(bytes).layout();
        layout.fat_offset as usize * layout.bytes_per_sector as usize + cluster as usize * 4
    }

    /// Set or clear `cluster`'s bit in the allocation bitmap.
    fn mark(bytes: &mut [u8], cluster: u32, in_use: bool) {
        let bitmap = cluster_at(bytes, reader(bytes).layout().bitmap_cluster);
        let bit = (cluster - FIRST_CLUSTER) as usize;
        if in_use {
            bytes[bitmap + bit / 8] |= 1 << (bit % 8);
        } else {
            bytes[bitmap + bit / 8] &= !(1 << (bit % 8));
        }
    }

    /// A cluster nothing on a small volume this crate wrote holds: the heap's last.
    fn spare_cluster(bytes: &[u8]) -> u32 {
        let mut r = reader(bytes);
        let last = FIRST_CLUSTER + r.layout().cluster_count - 1;
        assert!(
            r.is_allocated(last).expect("the bitmap") == Some(false),
            "the fixture's last cluster is free"
        );
        last
    }

    /// A vendor allocation entry: benign and secondary, addressing `cluster` alone as a
    /// consecutive run, under a vendor's GUID.
    fn vendor_allocation(cluster: u32, bytes_per_cluster: u32) -> [u8; DIR_ENTRY_SIZE] {
        let mut slot = [0u8; DIR_ENTRY_SIZE];
        slot[0] = EntryType::VENDOR_ALLOCATION.0;
        slot[1] = SECONDARY_ALLOCATION_POSSIBLE | SECONDARY_NO_FAT_CHAIN;
        slot[2..18].copy_from_slice(&[0x5a; 16]);
        slot[20..24].copy_from_slice(&cluster.to_le_bytes());
        slot[24..32].copy_from_slice(&u64::from(bytes_per_cluster).to_le_bytes());
        slot
    }

    #[test]
    fn a_benign_entry_this_reader_does_not_know_heads_a_set_it_passes_over_whole() {
        // The generic template: a primary records how many secondaries follow it and a
        // checksum over all of them, and a benign one an implementation does not recognize is
        // passed over together with its set (documented). Here an unassigned benign primary
        // with a vendor extension behind it, the shape a vendor writes.
        let mut bytes = image_of(TreeBuilder::new());
        let root = reader(&bytes).layout().first_cluster_of_root;
        let at = cluster_at(&bytes, root) + 4 * DIR_ENTRY_SIZE;
        assert_eq!(bytes[at], 0, "the root ends at its fifth slot");
        bytes[at] = 0xA5; // in use, primary, benign, code 5
        bytes[at + 1] = 1;
        bytes[at + DIR_ENTRY_SIZE] = EntryType::VENDOR_EXTENSION.0;
        bytes[at + DIR_ENTRY_SIZE + 2..at + DIR_ENTRY_SIZE + 18].copy_from_slice(&[0x5a; 16]);
        refresh_set_checksum(&mut bytes, at);
        assert!(
            root_entries(&bytes).is_ok(),
            "its secondary is its own, not a stray"
        );
        assert!(scan_of(&bytes).is_empty(), "{:#?}", scan_of(&bytes));

        // Its checksum is held to its bytes, as every set's is.
        bytes[at + DIR_ENTRY_SIZE + 20] ^= 1;
        assert!(matches!(
            root_entries(&bytes),
            Err(ReadError::SetChecksumMismatch { index: 4, .. })
        ));
    }

    #[test]
    fn a_volume_guid_entry_has_no_secondaries_and_sits_in_the_root() {
        // Documented: the volume GUID entry's secondary count is zero, and it is one of the
        // root's own entries.
        let bytes = image_of(TreeBuilder::new().directory(b"/D".to_vec(), meta(0o755)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let d = cluster_at(&bytes, {
            let mut r = reader(&bytes);
            r.lookup(b"/D")
                .expect("the directory")
                .storage
                .first_cluster()
                .expect("a cluster")
        });
        let at = (0..)
            .map(|n| cluster_at(&bytes, root) + n * DIR_ENTRY_SIZE)
            .find(|&at| bytes[at] == 0)
            .expect("a free slot");
        let mut guid = bytes.clone();
        guid[at] = EntryType::VOLUME_GUID.0;
        guid[at + 1] = 1;
        guid[at + DIR_ENTRY_SIZE] = EntryType::VENDOR_EXTENSION.0;
        refresh_set_checksum(&mut guid, at);
        let found = scan_of(&guid);
        assert!(
            found
                .iter()
                .any(|f| f.detail.contains("declares 1 secondary entries")
                    && f.severity == Severity::Conformance),
            "{found:#?}"
        );
        assert!(
            !found.iter().any(|f| f.detail.contains("stray")),
            "{found:#?}"
        );

        let mut misplaced = bytes.clone();
        misplaced[d] = EntryType::VOLUME_GUID.0;
        refresh_set_checksum(&mut misplaced, d);
        let found = scan_of(&misplaced);
        assert!(
            found.iter().any(|f| f.detail.contains("volume GUID")),
            "{found:#?}"
        );
    }

    #[test]
    fn what_a_benign_entry_allocates_is_claimed_by_the_scan() {
        // A vendor allocation entry owns the clusters it addresses (documented), so they are
        // neither lost nor free to another stream, whether it sits behind a benign primary
        // or in a file's set.
        let fixture =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![1; 300], meta(0o644)));
        let (root, bytes_per_cluster) = {
            let r = reader(&fixture);
            (
                r.layout().first_cluster_of_root,
                r.layout().bytes_per_cluster,
            )
        };
        let spare = spare_cluster(&fixture);
        let file = set_at(&fixture, root, "F.BIN");
        let first = u32::from_le_bytes(
            fixture[file + DIR_ENTRY_SIZE + 20..file + DIR_ENTRY_SIZE + 24]
                .try_into()
                .expect("four bytes"),
        );
        let after_file = file + 3 * DIR_ENTRY_SIZE;
        assert_eq!(
            fixture[after_file], 0,
            "the root ends behind the file's set"
        );

        // Behind a benign primary.
        let under_primary = |cluster: u32| {
            let mut bytes = fixture.clone();
            bytes[after_file] = 0xA5;
            bytes[after_file + 1] = 1;
            let slot = vendor_allocation(cluster, bytes_per_cluster);
            bytes[after_file + DIR_ENTRY_SIZE..after_file + 2 * DIR_ENTRY_SIZE]
                .copy_from_slice(&slot);
            refresh_set_checksum(&mut bytes, after_file);
            bytes
        };
        // In the file's own set, behind its name.
        let in_file = |cluster: u32| {
            let mut bytes = fixture.clone();
            let slot = vendor_allocation(cluster, bytes_per_cluster);
            bytes[after_file..after_file + DIR_ENTRY_SIZE].copy_from_slice(&slot);
            bytes[file + 1] += 1;
            refresh_set_checksum(&mut bytes, file);
            bytes
        };
        for (what, place) in [
            (
                "behind a benign primary",
                &under_primary as &dyn Fn(u32) -> Vec<u8>,
            ),
            ("in a file's set", &in_file),
        ] {
            // Its cluster in use: nothing to say.
            let mut bytes = place(spare);
            mark(&mut bytes, spare, true);
            assert!(scan_of(&bytes).is_empty(), "{what}: {:#?}", scan_of(&bytes));
            assert!(root_entries(&bytes).is_ok(), "{what}");
            // Free in the bitmap: the allocation is held to it, as a stream's is.
            let found = scan_of(&place(spare));
            assert!(
                found
                    .iter()
                    .any(|f| f.detail.contains("the allocation bitmap says it is free")),
                "{what}: {found:#?}"
            );
            // The file's own cluster: two owners.
            let found = scan_of(&place(first));
            assert!(
                found
                    .iter()
                    .any(|f| f.detail.contains("occupied by more than one stream")),
                "{what}: {found:#?}"
            );
        }
    }

    #[test]
    fn a_directory_whose_two_lengths_differ_is_named_and_read_to_its_length() {
        // Documented: a directory's written length is its length. The pinned `fsck.exfat`
        // accepts the pair and reads the directory to its length (observed), and so does this.
        let mut bytes = image_of(
            TreeBuilder::new()
                .directory(b"/D".to_vec(), meta(0o755))
                .file(b"/D/F.TXT".to_vec(), b"f", meta(0o644)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        let d = set_at(&bytes, root, "D");
        let stream = d + DIR_ENTRY_SIZE;
        bytes[stream + 8..stream + 16].copy_from_slice(&0u64.to_le_bytes());
        refresh_set_checksum(&mut bytes, d);

        let found = scan_of(&bytes);
        let named: Vec<&Finding> = found
            .iter()
            .filter(|f| f.detail.contains("where a directory's two lengths are one"))
            .collect();
        assert_eq!(named.len(), 1, "{found:#?}");
        assert_eq!(named[0].severity, Severity::Conformance);
        assert!(
            !found.iter().any(|f| f.detail.contains("reads as zeros")),
            "a directory's slots are not a region read as zeros: {found:#?}"
        );
        assert!(
            lenient_paths(&bytes).contains(&b"/D/F.TXT".to_vec()),
            "the entry inside is read"
        );
        assert!(
            Reader::open(Cursor::new(bytes.as_slice()))
                .expect("open")
                .walk()
                .is_err(),
            "a strict walk refuses it"
        );
    }

    #[test]
    fn a_chain_running_past_its_stream_s_length_is_named_and_claimed() {
        // A one-cluster file, chained through the table rather than declared consecutive, whose
        // chain runs on through two clusters more.
        let fixture =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![1; 300], meta(0o644)));
        let root = reader(&fixture).layout().first_cluster_of_root;
        let file = set_at(&fixture, root, "F.BIN");
        let stream = file + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(fixture[stream + 20..stream + 24].try_into().expect("four"));
        let spare = spare_cluster(&fixture);
        let (one, two) = (spare - 1, spare);
        let chained = |marked: bool| {
            let mut bytes = fixture.clone();
            bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
            refresh_set_checksum(&mut bytes, file);
            for (from, to) in [
                (first, one),
                (one, two),
                (two, super::super::ondisk::END_OF_CHAIN),
            ] {
                let at = table_at(&bytes, from);
                bytes[at..at + 4].copy_from_slice(&to.to_le_bytes());
            }
            mark(&mut bytes, one, marked);
            mark(&mut bytes, two, marked);
            bytes
        };
        // The file still reads its own byte count, whatever the chain holds past it.
        let marked = chained(true);
        let mut r = lenient(&marked);
        let node = r.lookup(b"/F.BIN").expect("look up");
        assert_eq!(r.read_data(&node).expect("read").len(), 300);

        let found = scan_of(&chained(true));
        let past: Vec<&Finding> = found
            .iter()
            .filter(|f| {
                f.detail
                    .contains("bytes of clusters and its stream records 300")
            })
            .collect();
        assert_eq!(past.len(), 1, "{found:#?}");
        assert_eq!(past[0].severity, Severity::Integrity);
        assert!(
            !found
                .iter()
                .any(|f| f.detail.contains("reached by nothing")),
            "{found:#?}"
        );
        // Claimed, so a bitmap calling them free is held to it as well.
        let found = scan_of(&chained(false));
        assert_eq!(
            found
                .iter()
                .filter(|f| f.detail.contains("the allocation bitmap says it is free"))
                .count(),
            2,
            "{found:#?}"
        );
    }

    /// The cluster at `index` of the chain beginning at `first`, read from the table.
    fn chain_at(bytes: &[u8], first: u32, index: u32) -> u32 {
        let mut cluster = first;
        for _ in 0..index {
            let at = table_at(bytes, cluster);
            cluster = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four"));
        }
        cluster
    }

    /// Move cluster `index` of the chain beginning at `first` to the free cluster `to`: its
    /// bytes, the link to it and its own link, and the bitmap's account of both — written to
    /// the bitmap before the move, so a chain that is the bitmap's own carries them along. The
    /// cluster it leaves is zeroed.
    fn relocate(bytes: &mut [u8], first: u32, index: u32, to: u32) {
        // Every offset is taken before anything moves: the volume does not open between the
        // edits below.
        let before = chain_at(bytes, first, index - 1);
        let moved = chain_at(bytes, first, index);
        let links = [
            table_at(bytes, before),
            table_at(bytes, to),
            table_at(bytes, moved),
        ];
        let after = u32::from_le_bytes(bytes[links[2]..links[2] + 4].try_into().expect("four"));
        let size = reader(bytes).layout().bytes_per_cluster as usize;
        let (from, into) = (cluster_at(bytes, moved), cluster_at(bytes, to));
        mark(bytes, to, true);
        mark(bytes, moved, false);
        let held = bytes[from..from + size].to_vec();
        bytes[into..into + size].copy_from_slice(&held);
        // Emptied, so a reader that took the old place for granted reads nothing it wants.
        bytes[from..from + size].fill(0);
        for (at, link) in links.into_iter().zip([to, after, 0]) {
            bytes[at..at + 4].copy_from_slice(&link.to_le_bytes());
        }
    }

    /// Delete the set at `at` as the pinned library does (observed): the in-use bit of each of
    /// its entries cleared, and the clusters of its run marked free.
    fn delete(bytes: &mut [u8], at: usize) {
        let stream = at + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(bytes[stream + 20..stream + 24].try_into().expect("four"));
        let length = u64::from_le_bytes(bytes[stream + 24..stream + 32].try_into().expect("eight"));
        let per = u64::from(reader(bytes).layout().bytes_per_cluster);
        for cluster in first..first + length.div_ceil(per) as u32 {
            mark(bytes, cluster, false);
        }
        for slot in 0..=usize::from(bytes[at + 1]) {
            bytes[at + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
        }
    }

    /// Give the set at `at` the consecutive run of `clusters` clusters from `first`, its
    /// checksum with it.
    fn run_set(bytes: &mut [u8], at: usize, first: u32, clusters: u32) {
        let length = u64::from(clusters) * u64::from(reader(bytes).layout().bytes_per_cluster);
        let stream = at + DIR_ENTRY_SIZE;
        bytes[stream + 1] |= SECONDARY_NO_FAT_CHAIN;
        bytes[stream + 8..stream + 16].copy_from_slice(&length.to_le_bytes());
        bytes[stream + 20..stream + 24].copy_from_slice(&first.to_le_bytes());
        bytes[stream + 24..stream + 32].copy_from_slice(&length.to_le_bytes());
        refresh_set_checksum(bytes, at);
    }

    #[test]
    fn a_free_count_the_bitmap_cannot_give_is_not_known_and_the_rest_are() {
        // The bitmap's chain ends after its first cluster, which describes the heap's first
        // 4,096. What that says of a deleted file there stands, and a deleted file past it is
        // listed with no count.
        let mut bytes = small_clusters(
            TreeBuilder::new()
                .file(b"/far.bin".to_vec(), vec![1; 700], meta(0o644))
                .file(b"/near.bin".to_vec(), vec![2; 700], meta(0o644)),
        );
        let layout = *reader(&bytes).layout();
        assert!(layout.bitmap_bytes > 512 && layout.cluster_count > 5_000);
        let root = layout.first_cluster_of_root;
        let (far, near) = (
            set_at(&bytes, root, "far.bin"),
            set_at(&bytes, root, "near.bin"),
        );
        delete(&mut bytes, near);
        delete(&mut bytes, far);
        for slot in 0..3 {
            bytes[far + slot * DIR_ENTRY_SIZE] |= EntryType::IN_USE;
        }
        run_set(&mut bytes, far, 5_000, 2);
        for slot in 0..3 {
            bytes[far + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
        }
        let held = |bytes: &[u8]| -> Vec<(Vec<u8>, Option<u32>)> {
            let mut r = lenient(bytes);
            let found = r.walk_deleted().expect("walk the deleted sets");
            (0..found.entries().len())
                .map(|at| {
                    let run = found.entries()[at].entry.run.expect("a run");
                    (found.path(at), run.free)
                })
                .collect()
        };
        let whole = [
            (b"/far.bin".to_vec(), Some(2)),
            (b"/near.bin".to_vec(), Some(2)),
        ];
        assert_eq!(held(&bytes), whole);

        let link = table_at(&bytes, layout.bitmap_cluster);
        bytes[link..link + 4].copy_from_slice(&crate::exfat::ondisk::BAD_CLUSTER.to_le_bytes());
        assert_eq!(
            held(&bytes),
            [
                (b"/far.bin".to_vec(), None),
                (b"/near.bin".to_vec(), Some(2)),
            ]
        );
        assert!(
            reader(&bytes).walk_deleted().is_err(),
            "a strict read says so"
        );
    }

    #[test]
    fn a_cluster_two_deleted_directories_hold_is_read_once() {
        // Two deleted directories' runs overlap, as two crafted sets may say. Each set in the
        // clusters is found once, whichever of the two is read first, and a directory whose
        // first cluster is part of the other's run is not read.
        let mut tree = TreeBuilder::new();
        for dir in ["a", "b"] {
            tree = tree.directory(format!("/{dir}").into_bytes(), meta(0o755));
        }
        for file in 0..40 {
            tree = tree.file(format!("/a/{file:02}").into_bytes(), b"", meta(0o644));
        }
        let built = small_clusters(tree);
        let root = reader(&built).layout().first_cluster_of_root;
        let a = set_at(&built, root, "a");
        let b = set_at(&built, root, "b");
        assert!(a < b, "the writer keeps a directory's names in order");
        let first = reader(&built)
            .lookup(b"/a")
            .expect("the directory")
            .storage
            .first_cluster()
            .expect("it has clusters");

        // Which of the two sets names the whole run of eight clusters, and which the last six.
        for (whole, tail, read, cut) in [(a, b, [true, false], false), (b, a, [true, true], true)] {
            let mut bytes = built.clone();
            let start = cluster_at(&bytes, first);
            for slot in 0..8 * 16 {
                bytes[start + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
            }
            run_set(&mut bytes, whole, first, 8);
            run_set(&mut bytes, tail, first + 2, 6);
            delete(&mut bytes, whole);
            delete(&mut bytes, tail);
            let mut r = lenient(&bytes);
            let found = r.walk_deleted().expect("walk the deleted sets");
            let mut names: Vec<Vec<u8>> = found
                .entries()
                .iter()
                .map(|walked| walked.entry.name.clone())
                .collect();
            let total = names.len();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), total, "no set twice");
            assert!(
                total > 2 + 35,
                "{total} of the 42 sets, less one a cut may split"
            );
            let contents = [0, 1].map(|at| found.entries()[at].contents.is_some());
            assert_eq!(contents, read);
            let last = found.directories().last().expect("the directories read");
            assert_eq!(
                last.cut, cut,
                "a run that meets one already read ends there"
            );
        }
    }

    #[test]
    fn the_last_of_the_names_a_deleted_directory_had_is_the_one_it_is_read_under() {
        let mut bytes = small_clusters(
            TreeBuilder::new()
                .directory(b"/first".to_vec(), meta(0o755))
                .directory(b"/second".to_vec(), meta(0o755))
                .file(b"/second/held.txt".to_vec(), b"", meta(0o644)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        let held = reader(&bytes)
            .lookup(b"/second")
            .expect("the directory")
            .storage
            .first_cluster()
            .expect("it has a cluster");
        let sets = [
            set_at(&bytes, root, "first"),
            set_at(&bytes, root, "second"),
        ];
        let inside = set_at(&bytes, held, "held.txt");
        delete(&mut bytes, inside);
        run_set(&mut bytes, sets[0], held, 1);
        for set in sets {
            delete(&mut bytes, set);
        }
        let mut r = lenient(&bytes);
        let found = r.walk_deleted().expect("walk the deleted sets");
        let paths: Vec<Vec<u8>> = (0..found.entries().len())
            .map(|at| found.path(at))
            .collect();
        assert_eq!(
            paths,
            [
                b"/first".to_vec(),
                b"/second".to_vec(),
                b"/second/held.txt".to_vec()
            ]
        );
        let read = found.entries()[1].contents.expect("the directory is read");
        assert_eq!(found.entries()[0].contents, Some(read));
        assert_eq!(found.directories()[read].entry, Some(1));
        assert_eq!(found.directory_path(read), b"/second");
    }

    #[test]
    fn a_deleted_directory_that_grew_is_read_as_far_as_the_longest_of_its_names_records() {
        // A directory of one cluster is moved, and grows under its new name. The set the move
        // left still records one cluster, wherever of the two the walk ends at.
        let mut tree = TreeBuilder::new();
        for dir in ["a", "b"] {
            tree = tree.directory(format!("/{dir}").into_bytes(), meta(0o755));
        }
        for file in 0..14 {
            tree = tree.file(format!("/a/{file:02}").into_bytes(), b"", meta(0o644));
        }
        let built = small_clusters(tree);
        let root = reader(&built).layout().first_cluster_of_root;
        let (a, b) = (set_at(&built, root, "a"), set_at(&built, root, "b"));
        let first = reader(&built)
            .lookup(b"/a")
            .expect("the directory")
            .storage
            .first_cluster()
            .expect("it has clusters");
        // Three clusters: forty-two slots of sets, and an end after them.
        for (stale, grown) in [(a, b), (b, a)] {
            let mut bytes = built.clone();
            let start = cluster_at(&bytes, first);
            for slot in 0..14 * 3 {
                bytes[start + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
            }
            run_set(&mut bytes, stale, first, 1);
            run_set(&mut bytes, grown, first, 3);
            delete(&mut bytes, stale);
            delete(&mut bytes, grown);
            let mut r = lenient(&bytes);
            let found = r.walk_deleted().expect("walk the deleted sets");
            assert_eq!(found.entries().len(), 2 + 14, "every file of it");
            let read = found.entries()[0].contents.expect("it is read");
            assert_eq!(found.entries()[1].contents, Some(read));
            let directory = &found.directories()[read];
            assert_eq!(directory.entry, Some(1), "under the later slot");
            assert_eq!(directory.node.data_length, 3 * 512);
            assert!(!directory.cut, "its end was met");

            // With the longer run in use in part, the shorter is what is read, and it says that
            // the directory may go on.
            mark(&mut bytes, first + 2, true);
            let mut r = lenient(&bytes);
            let found = r.walk_deleted().expect("walk the deleted sets");
            assert_eq!(found.entries().len(), 2 + 5, "one cluster's whole sets");
            let read = found.entries()[0].contents.expect("it is read");
            assert_eq!(found.entries()[1].contents, Some(read));
            assert!(found.directories()[read].cut);
            assert!(found.entries().iter().all(|walked| walked.unread.is_none()));
        }
    }

    #[test]
    fn a_deleted_directory_that_was_not_read_says_why() {
        let mut bytes = small_clusters(
            TreeBuilder::new()
                .directory(b"/none".to_vec(), meta(0o755))
                .directory(b"/used".to_vec(), meta(0o755))
                .file(b"/kept.txt".to_vec(), b"kept", meta(0o644)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        let kept = reader(&bytes)
            .lookup(b"/kept.txt")
            .expect("the file")
            .storage
            .first_cluster()
            .expect("it has a cluster");
        let heap = reader(&bytes).layout().cluster_count;
        let (none, used) = (set_at(&bytes, root, "none"), set_at(&bytes, root, "used"));
        run_set(&mut bytes, none, heap + 2, 1);
        delete(&mut bytes, none);
        run_set(&mut bytes, used, kept, 1);
        // The directory's marks alone go, so its cluster stays the live file's.
        for slot in 0..3 {
            bytes[used + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
        }
        let mut r = lenient(&bytes);
        let found = r.walk_deleted().expect("walk the deleted sets");
        let mut why: Vec<_> = (0..found.entries().len())
            .map(|at| (found.path(at), found.entries()[at].unread))
            .collect();
        why.sort();
        assert_eq!(
            why,
            [
                (b"/none".to_vec(), Some(crate::DeletedUnread::NoCluster)),
                (b"/used".to_vec(), Some(crate::DeletedUnread::NotFree)),
            ]
        );
    }

    #[test]
    fn a_deleted_directory_past_the_longest_path_is_not_read_and_says_so() {
        // Sixteen deleted directories, each in the one before it under a name of 255 bytes. The
        // last one's path is three bytes past the longest a walk builds.
        let name = "n".repeat(255);
        let mut tree = TreeBuilder::new();
        for at in 0..=16 {
            tree = tree.directory(format!("/d{at:02}").into_bytes(), meta(0o755));
            tree = tree.directory(format!("/d{at:02}/{name}").into_bytes(), meta(0o755));
        }
        let mut bytes = small_clusters(tree);
        let dirs: Vec<(u32, u32)> = (0..=16)
            .map(|at| {
                let node = reader(&bytes)
                    .lookup(format!("/d{at:02}").as_bytes())
                    .expect("the directory");
                let first = node.storage.first_cluster().expect("it has clusters");
                (first, node.data_length.div_ceil(512) as u32)
            })
            .collect();
        for at in 0..16 {
            let set = set_at(&bytes, dirs[at].0, &name);
            delete(&mut bytes, set);
            let (first, clusters) = dirs[at + 1];
            for slot in 0..19 {
                bytes[set + slot * DIR_ENTRY_SIZE] |= EntryType::IN_USE;
            }
            run_set(&mut bytes, set, first, clusters);
            for slot in 0..19 {
                bytes[set + slot * DIR_ENTRY_SIZE] &= !EntryType::IN_USE;
            }
        }
        // The names they had in the root go whole, so what is below the first is all that is
        // left of the others.
        for at in 1..=16 {
            let mut name = vec![EntryType::FILE_NAME.0, 0];
            name.extend(format!("d{at:02}").bytes().flat_map(|unit| [unit, 0]));
            let entry = bytes.windows(8).position(|w| w == name);
            let set = entry.expect("its name entry") - 2 * DIR_ENTRY_SIZE;
            delete(&mut bytes, set);
            for slot in 0..3 {
                bytes[set + slot * DIR_ENTRY_SIZE] = 0x01;
            }
        }
        let mut r = lenient(&bytes);
        let found = r.walk_deleted().expect("walk the deleted sets");
        assert_eq!(found.entries().len(), 16);
        for (at, walked) in found.entries().iter().enumerate() {
            let len = found.path(at).len();
            assert_eq!(len, 4 + 256 * (at + 1));
            let why = (len > 4096).then_some(crate::DeletedUnread::PathTooLong);
            assert_eq!(walked.unread, why, "{len}");
            assert_eq!(walked.contents.is_some(), why.is_none(), "{len}");
        }
    }

    #[test]
    fn a_deleted_entry_names_another_that_holds_one_of_its_clusters() {
        let mut tree = TreeBuilder::new();
        for file in ["a", "b", "c", "d"] {
            tree = tree.file(format!("/{file}").into_bytes(), vec![7; 1536], meta(0o644));
        }
        let mut bytes = small_clusters(tree);
        let root = reader(&bytes).layout().first_cluster_of_root;
        let spare = 5_000;
        // The first holds the second whole, the third begins at its last cluster, and the
        // fourth begins where the third ends.
        let runs = [("a", 0, 6), ("b", 1, 2), ("c", 5, 3), ("d", 8, 3)];
        for (name, at, clusters) in runs {
            let set = set_at(&bytes, root, name);
            run_set(&mut bytes, set, spare + at, clusters);
            delete(&mut bytes, set);
        }
        let mut r = lenient(&bytes);
        let found = r.walk_deleted().expect("walk the deleted sets");
        let shared: Vec<_> = found.entries().iter().map(|walked| walked.shared).collect();
        assert_eq!(shared, [Some(1), Some(0), Some(0), None]);
    }

    /// A volume of six mebibytes, which convention formats at 512-byte clusters: sixteen slots
    /// a cluster, an up-case table of twelve clusters, and a bitmap of three.
    fn small_clusters(source: TreeBuilder) -> Vec<u8> {
        format(source, 6 << 20, FormatOptions::new(0x1234_5678))
            .expect("format")
            .into_bytes()
    }

    #[test]
    fn a_resident_whose_chain_is_not_consecutive_is_read_through_the_table() {
        // The up-case table and the bitmap are found by their chains (documented), and a
        // driver may have placed either anywhere. Each is given a second cluster that is not
        // the one after its first, and read whole.
        let fixture = small_clusters(TreeBuilder::new().file(
            b"/Mixed Case.TXT".to_vec(),
            b"folded",
            meta(0o644),
        ));
        let layout = *reader(&fixture).layout();
        assert_eq!(layout.bytes_per_cluster, 512);
        assert!(
            layout.upcase_bytes > 512 && layout.bitmap_bytes > 512,
            "{layout:?}"
        );
        let spare = spare_cluster(&fixture);
        for (what, first) in [
            ("the up-case table", layout.upcase_cluster),
            ("the allocation bitmap", layout.bitmap_cluster),
        ] {
            let mut bytes = fixture.clone();
            relocate(&mut bytes, first, 1, spare);
            assert_eq!(
                chain_at(&bytes, first, 1),
                spare,
                "{what}: the fixture's chain"
            );
            assert_ne!(spare, first + 1, "{what}: not consecutive");
            // A strict open reads the table's checksum through the chain, and the folding the
            // table holds is what finds the name in another case.
            let mut r = Reader::open(Cursor::new(bytes.as_slice()))
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(r.lookup(b"/mixed case.txt").is_ok(), "{what}");
            assert!(scan_of(&bytes).is_empty(), "{what}: {:#?}", scan_of(&bytes));
        }
    }

    #[test]
    fn an_entry_set_crossing_from_one_cluster_to_the_next_is_read_whole() {
        // Sixteen slots a cluster, and sets of three and four slots behind the root's own
        // entries, so some set begins in one cluster and ends in the next.
        let mut source = TreeBuilder::new();
        let mut want = Vec::new();
        for n in 0..12u8 {
            let name = if n % 2 == 0 {
                format!("/F{n}.TXT")
            } else {
                format!("/a name of twenty units {n:02}.txt")
            };
            source = source.file(name.clone().into_bytes(), vec![n; 40], meta(0o644));
            want.push((name, vec![n; 40]));
        }
        let bytes = small_clusters(source);
        let mut r = reader(&bytes);
        let root = r.root();
        let mut slots: Vec<(EntryType, u32, u32)> = Vec::new();
        r.for_each_slot::<ReadError>(&root, None, |_, step| {
            let Step::Slot(slot) = step else {
                unreachable!("nothing is listed")
            };
            slots.push((slot.entry_type(), slot.bytes[1].into(), slot.cluster));
            Ok(ControlFlow::Continue(()))
        })
        .expect("the root's slots");
        let crossing = slots
            .iter()
            .enumerate()
            .any(|(at, &(kind, count, cluster))| {
                kind == EntryType::FILE
                    && slots
                        .get(at + count as usize)
                        .is_some_and(|&(_, _, last)| last != cluster)
            });
        assert!(crossing, "no set crosses a cluster: {slots:?}");
        for (name, contents) in want {
            let node = r.lookup(name.as_bytes()).expect("look up");
            assert_eq!(r.read_data(&node).expect("read"), contents, "{name}");
        }
        assert!(scan_of(&bytes).is_empty(), "{:#?}", scan_of(&bytes));
    }

    #[test]
    fn a_name_carrying_a_character_the_format_reserves_is_named_and_handed_back() {
        let mut bytes = image_of(TreeBuilder::new().file(b"/AB.TXT".to_vec(), b"x", meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "AB.TXT");
        // The second unit of the name, `B`, becomes `:`, and the hash follows it so the case is
        // the character alone.
        let name = set + 2 * DIR_ENTRY_SIZE + 2;
        bytes[name + 2..name + 4].copy_from_slice(&u16::from(b':').to_le_bytes());
        let units: Vec<u16> = "A:.TXT".encode_utf16().collect();
        let hash = name_hash(&reader(&bytes).upcase.fold(&units));
        bytes[set + DIR_ENTRY_SIZE + 4..set + DIR_ENTRY_SIZE + 6]
            .copy_from_slice(&hash.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        assert!(matches!(
            root_entries(&bytes),
            Err(ReadError::ReservedCharacter { code: 0x3a, .. })
        ));
        assert!(
            lenient_paths(&bytes).contains(&b"/A:.TXT".to_vec()),
            "handed back as stored"
        );
        let found = scan_of(&bytes);
        assert!(
            found
                .iter()
                .any(|f| f.detail.contains("0x003a") && f.severity == Severity::Conformance),
            "{found:#?}"
        );
    }

    #[test]
    fn two_names_the_volume_folds_to_one_are_integrity_damage() {
        // `ab.txt` beside `AB.TXT`: one name to the volume's up-case table, which the writer
        // refuses and a lookup cannot choose between.
        let mut bytes = image_of(
            TreeBuilder::new()
                .file(b"/AB.TXT".to_vec(), b"1", meta(0o644))
                .file(b"/AC.TXT".to_vec(), b"2", meta(0o644)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        let set = set_at(&bytes, root, "AC.TXT");
        let name = set + 2 * DIR_ENTRY_SIZE + 2;
        bytes[name + 2..name + 4].copy_from_slice(&u16::from(b'b').to_le_bytes());
        bytes[name..name + 2].copy_from_slice(&u16::from(b'a').to_le_bytes());
        let units: Vec<u16> = "ab.TXT".encode_utf16().collect();
        let hash = name_hash(&reader(&bytes).upcase.fold(&units));
        bytes[set + DIR_ENTRY_SIZE + 4..set + DIR_ENTRY_SIZE + 6]
            .copy_from_slice(&hash.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let found = scan_of(&bytes);
        let named: Vec<&Finding> = found
            .iter()
            .filter(|f| {
                f.detail
                    .contains("once folded through the volume's up-case table")
            })
            .collect();
        assert_eq!(named.len(), 1, "{found:#?}");
        assert_eq!(named[0].severity, Severity::Integrity);
        assert!(
            Reader::open(Cursor::new(bytes.as_slice()))
                .expect("open")
                .walk()
                .is_err(),
            "a strict walk refuses it"
        );
        let listed = lenient_paths(&bytes);
        assert!(listed.contains(&b"/AB.TXT".to_vec()) && listed.contains(&b"/ab.TXT".to_vec()));
    }

    #[test]
    fn an_entry_after_the_end_marker_is_named_once_and_never_handed_back() {
        let mut bytes = image_of(TreeBuilder::new().file(b"/XX".to_vec(), b"x", meta(0o644)));
        let root = reader(&bytes).layout().first_cluster_of_root;
        let at = cluster_at(&bytes, root);
        let set = set_at(&bytes, root, "XX");
        // The terminator moved ahead of the set, so the set is past the end of the directory.
        assert!(set > at);
        bytes[set] = 0;
        // ...and a used slot behind it, which every driver stops before reaching.
        let orphan = set + 4 * DIR_ENTRY_SIZE;
        bytes[orphan] = EntryType::VOLUME_GUID.0;

        let err = root_entries(&bytes).expect_err("a strict read refuses");
        assert!(matches!(err, ReadError::EntriesAfterEnd { .. }), "{err}");
        let entries = root_entries_lenient(&bytes);
        assert!(entries.is_empty(), "nothing past the marker is a name");
    }

    // -- the allocation record ----------------------------------------------------------

    #[test]
    fn a_cluster_a_stream_occupies_and_the_bitmap_calls_free_is_named() {
        // The bitmap is the volume's record of what is in use, so a stream occupying a
        // cluster it calls free is a volume in which the next allocation overwrites a file.
        // It is also the disagreement the checker misses: `fsck.exfat` objects only when a
        // cluster a file *chains through* is marked free, and every stream this writer emits
        // chains through nothing.
        let mut bytes =
            image_of(TreeBuilder::new().file(b"/F.BIN".to_vec(), vec![0x5a; 300], meta(0o644)));
        let (root, bitmap_cluster) = {
            let r = reader(&bytes);
            (r.layout().first_cluster_of_root, r.layout().bitmap_cluster)
        };
        let stream = set_at(&bytes, root, "F.BIN") + DIR_ENTRY_SIZE;
        let first = u32::from_le_bytes(bytes[stream + 20..stream + 24].try_into().unwrap());
        let bit = (first - FIRST_CLUSTER) as usize;
        let at = cluster_at(&bytes, bitmap_cluster) + bit / 8;
        assert_ne!(bytes[at] & (1 << (bit % 8)), 0, "the bit was set");
        bytes[at] &= !(1 << (bit % 8));

        let found = scan_of(&bytes);
        assert!(
            found
                .iter()
                .any(|a| a.detail.contains("the allocation bitmap says it is free")),
            "{found:#?}"
        );
        // The volume still reads: the disagreement is about the record, not about the bytes.
        let mut r = lenient(&bytes);
        let node = r.lookup(b"/F.BIN").expect("look up");
        assert_eq!(r.read_data(&node).expect("read").len(), 300);
    }

    #[test]
    fn clusters_the_bitmap_holds_and_nothing_reaches_are_named() {
        let mut bytes = image();
        let bitmap = cluster_at(&bytes, reader(&bytes).layout().bitmap_cluster);
        // Two bits high in the bitmap, for clusters nothing on the volume owns.
        bytes[bitmap + 40] |= 0b1001;

        let found = scan_of(&bytes);
        let lost = found
            .iter()
            .find(|a| a.detail.contains("reached by nothing"))
            .expect("the clusters are named");
        assert!(lost.detail.contains('2'), "{}", lost.detail);
        assert_eq!(lost.severity, Severity::Conformance);
    }

    #[test]
    fn a_reserved_table_entry_the_format_fixes_is_held_to_it() {
        let mut bytes = image();
        let fat = reader(&bytes).layout().fat_offset as usize
            * reader(&bytes).layout().bytes_per_sector as usize;
        bytes[fat + 4..fat + 8].copy_from_slice(&0u32.to_le_bytes());
        let found = scan_of(&bytes);
        assert!(
            found.iter().any(|a| a.detail.contains("table entry 1")),
            "{found:#?}"
        );
    }

    #[test]
    fn a_clean_volume_scans_clean_at_every_cluster_size_the_writer_reaches() {
        // The scan's own negative control: it has to be silent on a volume with nothing wrong
        // with it, or nothing above means anything. Three geometries, so the bitmap spans one
        // cluster on one of them and several on another.
        use crate::exfat::{ClusterSize, PlanRequest};
        for (bytes_total, cluster) in [
            (32u64 << 20, ClusterSize::Bytes(512)),
            (64 << 20, ClusterSize::Auto),
            (256 << 20, ClusterSize::Bytes(128 << 10)),
        ] {
            let options = FormatOptions::new(7).plan(PlanRequest::new(0).cluster_size(cluster));
            let image = format(tree(), bytes_total, options).expect("format");
            let bytes = image.into_bytes();
            let mut r = reader(&bytes);
            let report = r.scan();
            assert!(
                report.is_clean(),
                "{bytes_total} at {cluster:?}:\n{}",
                report.to_report().to_table()
            );
            assert_eq!(paths(&bytes).len(), 5);
        }
    }

    // -- the bounds ----------------------------------------------------------------------

    #[test]
    fn a_walk_stops_at_the_cap_a_caller_set() {
        let bytes = image();
        let mut r = Reader::open_with(
            Cursor::new(&bytes[..]),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(2)),
        )
        .expect("open");
        assert!(matches!(
            r.walk(),
            Err(ReadError::WalkTooLarge { limit: 2 })
        ));
    }

    #[test]
    fn a_whole_file_read_stops_at_the_cap_a_caller_set() {
        let bytes = image();
        let mut r = Reader::open_with(
            Cursor::new(&bytes[..]),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(1024)),
        )
        .expect("open");
        let node = r.lookup(b"/BIG.BIN").expect("look up");
        assert!(matches!(
            r.read_data(&node),
            Err(ReadError::FileTooLarge { size: 9_000, .. })
        ));
        // And a read into a caller's own buffer is bounded by the buffer instead, so a
        // partial read stays representable rather than becoming a refusal.
        let mut buf = [0u8; 16];
        assert_eq!(r.read_into(&node, 0, &mut buf).expect("read"), 16);
    }

    #[test]
    fn a_directory_that_points_at_itself_is_refused_strictly_and_bounded_leniently() {
        // Nothing in a directory entry says it does not point back up the tree. Descending
        // into a directory only the first time its first cluster is reached is what bounds
        // the walk, and the set checksum is refreshed so the cycle is what stops it. An exFAT
        // directory has one name, so a strict walk refuses the volume for the repeat.
        let mut bytes = image_of(
            TreeBuilder::new()
                .directory(b"/a".to_vec(), meta(0o755))
                .directory(b"/a/b".to_vec(), meta(0o755)),
        );
        let root = reader(&bytes).layout().first_cluster_of_root;
        let a_cluster = {
            let mut r = reader(&bytes);
            let node = r.lookup(b"/a").expect("look up");
            node.storage.first_cluster().expect("a directory has one")
        };
        let set = set_at(&bytes, a_cluster, "b");
        let stream = set + DIR_ENTRY_SIZE;
        bytes[stream + 20..stream + 24].copy_from_slice(&a_cluster.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);
        assert_ne!(a_cluster, root);

        let err = reader(&bytes).walk().expect_err("a strict walk refuses it");
        assert!(
            matches!(err, ReadError::RepeatedDirectory { cluster } if cluster == a_cluster),
            "{err}"
        );
        let names: Vec<Vec<u8>> = lenient(&bytes)
            .walk()
            .expect("a lenient walk is bounded")
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert_eq!(names, vec![b"/a".to_vec(), b"/a/b".to_vec()]);
        // The scan says what the strict walk stopped at, in the walk's words.
        let report = lenient(&bytes).scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == err.to_string() && a.severity == Severity::Integrity),
            "{}",
            report.to_report().to_table()
        );
    }

    /// Make the stream extension at `stream` a chained stream of `length` bytes, and patch the
    /// checksum of the set at `set` that holds it.
    fn chain_stream(bytes: &mut [u8], set: usize, length: u64) {
        let stream = set + DIR_ENTRY_SIZE;
        bytes[stream + 1] &= !SECONDARY_NO_FAT_CHAIN;
        bytes[stream + 8..stream + 16].copy_from_slice(&length.to_le_bytes());
        bytes[stream + 24..stream + 32].copy_from_slice(&length.to_le_bytes());
        refresh_set_checksum(bytes, set);
    }

    /// Point cluster `cluster`'s entry in the allocation table at `value`.
    fn link(bytes: &mut [u8], cluster: u32, value: u32) {
        let fat = {
            let r = reader(bytes);
            r.layout().fat_offset as usize * r.layout().bytes_per_sector as usize
        };
        let entry = fat + cluster as usize * 4;
        bytes[entry..entry + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn streams_recording_more_than_the_heap_between_them_are_refused_strictly_and_named() {
        // Three files each made to record most of the heap as a consecutive run, and none of
        // it written. Each length alone is one the heap could hold from where the file
        // begins, so no entry is at fault by itself; together they record more clusters than
        // the heap has, and a read of each to its length would hand out that many zeros.
        let mut source = TreeBuilder::new();
        for name in ["A.BIN", "B.BIN", "C.BIN"] {
            source = source.file(format!("/{name}").into_bytes(), b"x", meta(0o644));
        }
        let mut bytes = image_of(source);
        let (root, heap, bytes_per_cluster) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                r.layout().cluster_count,
                u64::from(r.layout().bytes_per_cluster),
            )
        };
        let most = u64::from(heap) * bytes_per_cluster / 10 * 4;
        for name in ["A.BIN", "B.BIN", "C.BIN"] {
            let set = set_at(&bytes, root, name);
            let stream = set + DIR_ENTRY_SIZE;
            bytes[stream + 24..stream + 32].copy_from_slice(&most.to_le_bytes());
            refresh_set_checksum(&mut bytes, set);
        }

        let err = reader(&bytes).walk().expect_err("a strict walk refuses it");
        assert!(
            matches!(err, ReadError::StreamsPastHeap { limit, .. } if limit == heap),
            "{err:?}"
        );
        let report = lenient(&bytes).scan();
        let said = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("clusters of stream between them"))
            .count();
        assert_eq!(said, 1, "{}", report.to_report().to_table());
        // A lenient walk lists the tree, and what bounds an extraction of it is the caller's.
        assert_eq!(lenient_paths(&bytes).len(), 3);
    }

    #[test]
    fn a_walk_reads_a_cluster_two_directories_reach_once() {
        // Eight directories, each chained into one run of clusters a file holds. The run and
        // every directory's own cluster are filled with entries the format marks unused, so
        // no end marker stops a read short of the length and no name counts against the
        // walk's bound on names: what bounds the reads is that a cluster is read as
        // directory storage once. A strict read refuses the volume at the second directory
        // to reach the run.
        const DIRECTORIES: usize = 8;
        const UNUSED: u8 = 0x05;
        let mut source = TreeBuilder::new();
        for i in 0..DIRECTORIES {
            source = source.directory(format!("/D{i}").into_bytes(), meta(0o755));
        }
        let mut bytes =
            image_of(source.file(b"/RUN.BIN".to_vec(), vec![UNUSED; 400_000], meta(0o644)));
        let (root, bytes_per_cluster) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                u64::from(r.layout().bytes_per_cluster),
            )
        };
        let (first, clusters) = {
            let mut r = reader(&bytes);
            let node = r.lookup(b"/RUN.BIN").expect("look up");
            let Storage::Contiguous(first) = node.storage else {
                panic!("the writer places a file as one run");
            };
            (first, node.data_length.div_ceil(bytes_per_cluster) as u32)
        };
        assert!(clusters >= 48, "the fixture's run is long: {clusters}");
        // The run as a chain in the table, which a directory chained into it follows.
        for n in 0..clusters {
            let next = if n + 1 == clusters {
                crate::exfat::ondisk::END_OF_CHAIN
            } else {
                first + n + 1
            };
            link(&mut bytes, first + n, next);
        }
        let length = (u64::from(clusters) + 1) * bytes_per_cluster;
        for i in 0..DIRECTORIES {
            let name = format!("D{i}");
            let own = {
                let mut r = reader(&bytes);
                let node = r.lookup(format!("/{name}").as_bytes()).expect("look up");
                node.storage.first_cluster().expect("a directory has one")
            };
            let at = cluster_at(&bytes, own);
            bytes[at..at + bytes_per_cluster as usize].fill(UNUSED);
            link(&mut bytes, own, first);
            let set = set_at(&bytes, root, &name);
            chain_stream(&mut bytes, set, length);
        }

        let err = reader(&bytes).walk().expect_err("a strict walk refuses it");
        assert_eq!(err, ReadError::CrossLinkedCluster { cluster: first });

        let start = cluster_at(&bytes, first) as u64;
        let end = start + u64::from(clusters) * bytes_per_cluster;
        let (source, reads) = crate::io::Counting::new(bytes);
        let mut r = Reader::open_with(source, &OpenOptions::new().policy(ReadPolicy::Lenient))
            .expect("open leniently");
        let names = r.walk().expect("a lenient walk").len();
        assert_eq!(names, DIRECTORIES + 1);
        // Reads beginning inside the run, which is every read of one of its clusters.
        let of_the_run = reads
            .borrow()
            .iter()
            .filter(|(offset, _)| (start..end).contains(offset))
            .count();
        assert_eq!(
            of_the_run, clusters as usize,
            "each cluster of the run, once"
        );
    }

    #[test]
    fn a_directory_whose_chain_breaks_keeps_the_entries_before_the_break() {
        // `/d` holds enough names to span clusters, is made a chained stream, and has the
        // table entry of its first cluster made a value no chain holds. The directory is
        // what its first cluster holds: a strict read names the entry, a lenient one keeps
        // every name read before it, and a scan names the entry once and goes on into the
        // directory.
        let mut source = TreeBuilder::new().directory(b"/d".to_vec(), meta(0o755));
        for n in 0..120 {
            source = source.file(format!("/d/N{n:03}.TXT").into_bytes(), b"x", meta(0o644));
        }
        let mut bytes = small_clusters(source);
        let (root, bytes_per_cluster) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                u64::from(r.layout().bytes_per_cluster),
            )
        };
        let (first, length) = {
            let mut r = reader(&bytes);
            let node = r.lookup(b"/d").expect("look up");
            (
                node.storage.first_cluster().expect("a directory has one"),
                node.data_length,
            )
        };
        assert!(
            length > bytes_per_cluster,
            "the fixture's directory spans clusters"
        );
        let set = set_at(&bytes, root, "d");
        chain_stream(&mut bytes, set, length);
        link(&mut bytes, first, 1);
        let broken = ReadError::BadChainEntry {
            cluster: first,
            entry: 1,
        };
        // Each name is a set of three entries, and a set the break cuts is not a name.
        let in_first = bytes_per_cluster as usize / (3 * DIR_ENTRY_SIZE);

        assert_eq!(
            reader(&bytes).walk().expect_err("a strict walk refuses it"),
            broken
        );
        let below = lenient_paths(&bytes)
            .iter()
            .filter(|p| p.starts_with(b"/d/"))
            .count();
        assert_eq!(
            below, in_first,
            "every name whole in the cluster before the break"
        );

        let report = lenient(&bytes).scan();
        let named = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains(&broken.to_string()))
            .count();
        assert_eq!(named, 1, "{}", report.to_report().to_table());
    }

    #[test]
    fn a_directory_ending_on_the_heaps_last_cluster_is_read_rather_than_refused() {
        // The fencepost a consecutive run invites: the cluster after a run is arithmetic, and
        // asking for the one past the last would refuse a directory that ends exactly where
        // the heap does — for running past an end it never reached. Nothing this writer
        // places lands there, which is why it is built rather than found.
        let mut bytes = image_of(TreeBuilder::new().directory(b"/d".to_vec(), meta(0o755)));
        let (root, last) = {
            let r = reader(&bytes);
            let layout = r.layout();
            (
                layout.first_cluster_of_root,
                FIRST_CLUSTER + layout.cluster_count - 1,
            )
        };
        let set = set_at(&bytes, root, "d");
        let stream = set + DIR_ENTRY_SIZE;
        bytes[stream + 20..stream + 24].copy_from_slice(&last.to_le_bytes());
        refresh_set_checksum(&mut bytes, set);

        let mut r = lenient(&bytes);
        let node = r.lookup(b"/d").expect("look the directory up");
        assert_eq!(node.storage, Storage::Contiguous(last));
        // The cluster holds zeros, which is an empty directory: the first slot ends it.
        assert!(r.read_dir(&node).expect("read the last cluster").is_empty());
    }

    #[test]
    fn a_directory_whose_chain_repeats_a_cluster_is_refused_rather_than_followed() {
        let mut bytes = image();
        let (root, fat) = {
            let r = reader(&bytes);
            (
                r.layout().first_cluster_of_root,
                r.layout().fat_offset as usize * r.layout().bytes_per_sector as usize,
            )
        };
        // The root's own chain, pointed back at itself.
        let entry = fat + root as usize * 4;
        bytes[entry..entry + 4].copy_from_slice(&root.to_le_bytes());
        let err = open_err(&bytes, ReadPolicy::Strict);
        assert!(matches!(err, ReadError::ChainTooLong { .. }), "{err}");
    }

    #[test]
    fn a_reader_never_panics_on_mangled_images() {
        // The never-panic contract: opening and every read path return errors on malformed
        // bytes, never crash. A deterministic smoke test over degenerate geometry,
        // truncations, and bit-flips of a valid image; the cargo-fuzz target in fuzz/ is the
        // exhaustive version.
        let image = image();

        fn drive(bytes: &[u8]) {
            if let Ok(mut r) = Reader::open(Cursor::new(bytes)) {
                let _ = r.volume_label();
                if let Ok(entries) = r.walk() {
                    for e in &entries {
                        let _ = r.read_data(&e.node);
                    }
                    for e in &entries {
                        let _ = r.lookup(&e.path);
                    }
                }
            }
            if let Ok(mut r) = Reader::open_with(
                Cursor::new(bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            ) {
                let report = r.scan();
                let _ = report.to_report().to_json();
                let _ = report.to_report().to_table();
                let _ = r.walk();
            }
            // At a nonzero base, which drives the base-relative addressing a volume inside a
            // larger image is read through.
            if let Ok(mut r) = Reader::open_with(
                Cursor::new(bytes),
                &OpenOptions::new().base(512).policy(ReadPolicy::Lenient),
            ) {
                let _ = r.scan();
            }
        }

        drive(&image);

        // Degenerate geometry that would divide by zero, overflow, or address outside the
        // volume if unguarded. Every one is a field of the Main Boot Sector at sector 0.
        for (off, len, fill) in [
            (72usize, 8usize, 0xffu8), // VolumeLength enormous
            (80, 4, 0xff),             // FatOffset past the volume
            (84, 4, 0xff),             // FatLength enormous
            (88, 4, 0xff),             // ClusterHeapOffset past the volume
            (92, 4, 0xff),             // ClusterCount enormous
            (96, 4, 0xff),             // FirstClusterOfRootDirectory outside the heap
            (108, 1, 0x00),            // BytesPerSectorShift zero
            (108, 1, 0xff),            // BytesPerSectorShift enormous
            (109, 1, 0xff),            // SectorsPerClusterShift enormous
            (110, 1, 0x00),            // NumberOfFats zero
        ] {
            let mut mangled = image.clone();
            mangled[off..off + len].fill(fill);
            drive(&mangled);
        }

        // Truncations at assorted lengths.
        for len in [0usize, 1, 511, 512, 513, 4096, 6144, 65_536, 1 << 20] {
            drive(&image[..len.min(image.len())]);
        }

        // Deterministic single-byte flips across the metadata region, one image reused
        // (flip, drive, restore) so the sweep stays cheap.
        let mut flip = image.clone();
        let span = flip.len().min(1 << 20);
        let mut i = 0usize;
        while i < span {
            let orig = flip[i];
            flip[i] ^= 0xff;
            drive(&flip);
            flip[i] = orig;
            i += 4093; // a prime stride so flips land on varied field offsets
        }

        // A few fixed non-image patterns.
        drive(&vec![0x00u8; 1 << 16]);
        drive(&vec![0xffu8; 1 << 16]);
        let ramp: Vec<u8> = (0..1u32 << 16).map(|k| (k % 256) as u8).collect();
        drive(&ramp);
    }

    // -- the shared surface --------------------------------------------------------------

    #[test]
    fn the_extraction_surface_answers_for_every_node_a_walk_reaches() {
        // What a sink sees, and the one thing that must be complete however little the format
        // records: an owner and a mode, both invented, both said to be.
        let bytes = image();
        let mut r = reader(&bytes);
        let synthesis = Synthesis::new();
        let mut seen = Vec::new();
        r.walk_tree::<TreeError, _>(|reader, entry| {
            let attrs = reader.stat(&entry.node, &synthesis)?;
            assert!(attrs.synthesized.contains(&Property::Ownership));
            assert!(attrs.synthesized.contains(&Property::Permissions));
            assert!(attrs.xattrs.is_empty());
            // No second name for a node: the format has none, so two paths are two nodes.
            assert_eq!(entry.shared, None);
            seen.push((entry.path.clone(), entry.kind));
            Ok(())
        })
        .expect("walk");
        assert_eq!(seen[0].0, Vec::<u8>::new(), "the root comes first");
        assert_eq!(seen.len(), 6);
        assert!(matches!(seen[1].1, NodeKind::File { size: 9_000 }));

        // A link target is an error rather than a value, this family having no links at all.
        let root = r.root();
        assert!(matches!(
            r.link_target(&root),
            Err(TreeError::Malformed { .. })
        ));
    }

    #[test]
    fn a_read_only_file_comes_back_with_its_write_bits_cleared() {
        // The one permission bit the format holds. The other eight came from the caller and
        // nothing in the volume speaks to them, which is why both are named as invented.
        let bytes = image();
        let mut r = reader(&bytes);
        let node = r
            .lookup(b"/DCIM/A name long enough to need two entries.txt")
            .expect("look up");
        let attrs = r.stat(&node, &Synthesis::new()).expect("stat");
        assert_eq!(attrs.meta.mode & 0o222, 0);
    }

    #[test]
    fn a_source_ending_is_filed_under_the_part_of_the_volume_it_ends_in() {
        // Where the source ends is a region of the volume, and the region is the subsystem a
        // scan files the finding under: the source ending among the clusters is not a fault
        // of the table that allocates them.
        for (region, category) in [
            (BOOT_REGIONS, Category::BootRegion),
            (TABLE_REGION, Category::AllocationTable),
            (HEAP_REGION, Category::ClusterHeap),
        ] {
            let err = ReadError::SourceEnds { sector: 9, region };
            assert_eq!(err.anomaly().category, category, "{region}");
        }
    }

    #[test]
    fn every_read_error_answers_with_an_anomaly_that_says_where_it_was() {
        // Exhaustive by construction: a variant added without a case here is a variant whose
        // severity nobody chose. The list is the enum's, and the assertion is only that each
        // answers rather than what it answers, which the cases above pin one at a time.
        let all = [
            ReadError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                message: "x".to_string(),
            },
            ReadError::Parse(ParseError::TooShort {
                structure: "x",
                need: 1,
                got: 0,
            }),
            ReadError::BadBootSector {
                detail: "x".to_string(),
            },
            ReadError::TexFat,
            ReadError::FatCount { count: 3 },
            ReadError::BootChecksumMismatch {
                sector: 0,
                computed: 1,
                stored: 2,
            },
            ReadError::BootChecksumSectorSplit { sector: 12 },
            ReadError::BackupBootRegionDiffers {
                sector: 12,
                detail: "x".to_string(),
            },
            ReadError::UnknownMinorRevision { minor: 3 },
            ReadError::BadExtendedBootSignature {
                sector: 1,
                found: 0,
                expected: EXTENDED_BOOT_SIGNATURE,
            },
            ReadError::ClusterOutOfRange { cluster: 9 },
            ReadError::BadChainEntry {
                cluster: 9,
                entry: 0,
            },
            ReadError::BadClusterInChain {
                cluster: BAD_CLUSTER,
            },
            ReadError::ChainTooLong {
                start: 2,
                clusters: 4,
            },
            ReadError::StreamTooShort {
                start: 2,
                declared: 8,
                held: 4,
            },
            ReadError::BadReservedEntry {
                index: 1,
                found: 0,
                expected: 1,
            },
            ReadError::FirstClusterOutOfRange {
                index: 0,
                cluster: 1,
            },
            ReadError::SourceEnds {
                sector: 9,
                region: HEAP_REGION,
            },
            ReadError::NamesReadAlike { index: 3, first: 0 },
            ReadError::NameRunsOn {
                index: 0,
                length: 1,
                unit: 1,
            },
            ReadError::ActiveTableAbsent,
            ReadError::MissingResident { resident: "x" },
            ReadError::UpcaseChecksumMismatch {
                computed: 1,
                stored: 2,
            },
            ReadError::UpcaseTooLong {
                bytes: 1 << 40,
                limit: MAX_UPCASE_BYTES,
            },
            ReadError::BitmapWrongSize {
                bytes: 1,
                clusters: 2,
            },
            ReadError::SetChecksumMismatch {
                index: 0,
                computed: 1,
                stored: 2,
            },
            ReadError::IncompleteEntrySet {
                index: 0,
                detail: "x".to_string(),
            },
            ReadError::StraySecondaryEntry { index: 0 },
            ReadError::UnknownCriticalEntry {
                index: 0,
                entry_type: 0x9F,
            },
            ReadError::IllFormedName { index: 0 },
            ReadError::NameHashMismatch {
                index: 0,
                computed: 1,
                stored: 2,
            },
            ReadError::HostileName { index: 0 },
            ReadError::ReservedCharacter {
                index: 0,
                code: 0x3a,
            },
            ReadError::IndistinguishableNames { index: 7, first: 4 },
            ReadError::DirectoryValidLength {
                index: 0,
                valid: 0,
                declared: 4096,
            },
            ReadError::ChainPastLength {
                start: 5,
                declared: 300,
                held: 12_288,
            },
            ReadError::VolumeGuidWithSecondaries { index: 0, count: 1 },
            ReadError::ExcessNameEntries {
                want: 1,
                have: 2,
                index: 0,
            },
            ReadError::MisplacedRootEntry {
                index: 0,
                entry_type: "x",
            },
            ReadError::DuplicateRootEntry {
                index: 0,
                entry_type: "x",
            },
            ReadError::LabelTooLong {
                count: 200,
                limit: MAX_LABEL_UNITS,
            },
            ReadError::LabelNulUnit,
            ReadError::IllFormedLabel,
            ReadError::LabelForbiddenCharacter { ch: '/' },
            ReadError::SecondBitmap,
            ReadError::BitmapReservedFlags { bits: 0x80 },
            ReadError::UpcaseMandatoryMapping {
                character: 0x61,
                maps_to: 0x61,
            },
            ReadError::EntriesAfterEnd { index: 0 },
            ReadError::DirectoryWithoutAllocation { index: 0 },
            ReadError::StreamWithoutAllocation {
                index: 0,
                declared: 9_000,
            },
            ReadError::AllocationWithoutLength {
                index: 0,
                first_cluster: 5,
            },
            ReadError::StreamPastHeap {
                declared: 1 << 40,
                limit: 1 << 20,
            },
            ReadError::DirectoryTooLong {
                index: 0,
                declared: 1 << 30,
                limit: MAX_DIRECTORY_BYTES,
            },
            ReadError::DirectoryLengthNotClusters {
                index: 0,
                declared: 1,
                bytes_per_cluster: 4096,
            },
            ReadError::ReservedAttributes {
                index: 0,
                bits: 0xF008,
            },
            ReadError::AllocationNotPossible { index: 0 },
            ReadError::NoFatChainWithoutAllocation { index: 0 },
            ReadError::MalformedTimestamp {
                index: 0,
                field: "creation time",
            },
            ReadError::UnsetTimestamp {
                index: 0,
                field: "access time",
            },
            ReadError::StreamsPastHeap {
                clusters: 9,
                limit: 8,
            },
            ReadError::ValidLengthPastEnd {
                valid: 2,
                declared: 1,
            },
            ReadError::ValidLengthTrails {
                valid: 1,
                declared: 2,
            },
            ReadError::ClusterNotAllocated { cluster: 2 },
            ReadError::LostClusters { count: 1, first: 2 },
            ReadError::CrossLinkedCluster { cluster: 2 },
            ReadError::SourceTooShort {
                sectors: 9,
                held: 8,
            },
            ReadError::PercentInUseOutOfRange { stated: 200 },
            ReadError::PercentInUseStale {
                stated: 4,
                in_use: 10,
                clusters: 15_872,
                actual: 0,
            },
            ReadError::VolumeDirty,
            ReadError::MediaFailure,
            ReadError::NotFound {
                path: b"/x".to_vec(),
            },
            ReadError::NotADirectory {
                path: b"/x".to_vec(),
            },
            ReadError::FileTooLarge { size: 2, limit: 1 },
            ReadError::PathTooLong { limit: MAX_PATH },
            ReadError::WalkTooLarge { limit: 1 },
        ];
        for err in all {
            let anomaly = err.anomaly();
            assert!(!anomaly.detail.is_empty(), "{err:?}");
            // The projection too: a coordinate and a byte offset are arithmetic over numbers
            // an image supplied, and the family and category ride along.
            let finding = anomaly.to_finding(512);
            assert_eq!(finding.family, Family::ExFat);
            assert_eq!(finding.category, anomaly.category.as_str());
        }
    }

    #[test]
    fn every_category_names_itself() {
        for category in [
            Category::BootRegion,
            Category::AllocationTable,
            Category::AllocationBitmap,
            Category::UpcaseTable,
            Category::Directory,
            Category::Source,
        ] {
            assert!(!category.as_str().is_empty());
        }
    }

    /// A little-endian 64-bit field of `bytes` at `at`, for a case that reads one back raw.
    fn bytes_u64(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
    }

    #[test]
    fn the_recommended_table_is_what_a_volume_this_crate_wrote_folds_through() {
        // The writer lays down the mapping every implementation writes, and the reader reads
        // whatever is there — so on this crate's own volumes the two are the same table, and
        // that is a fact worth asserting rather than assuming.
        let bytes = image();
        let r = reader(&bytes);
        let recommended = UpcaseTable::recommended();
        assert_eq!(r.upcase().folded_units(), recommended.folded_units());
        for unit in [b'a' as u16, 0x00E9, 0x03B1, 0x0430, 0x00DF] {
            assert_eq!(r.upcase().fold_unit(unit), recommended.fold_unit(unit));
        }
        assert_eq!(RECOMMENDED_UPCASE_TABLE.len(), 2918);
        assert_eq!(BOOT_CHECKSUM_SKIPS.len(), 3);
    }
}
