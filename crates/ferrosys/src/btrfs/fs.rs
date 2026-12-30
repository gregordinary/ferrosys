//! The filesystem view: inodes, the names they are known by, and where their bytes are.
//!
//! [`Volume`] hands back tree blocks at logical addresses and knows nothing about files. This
//! is the layer that reads the records inside them as a filesystem — an inode item as a `stat`,
//! a directory item as a name, an extent record as a run of a file's bytes — and it is what
//! [`Reader`] is.
//!
//! # Where a file lives, and how little of it is in one place
//!
//! A btrfs inode is not a structure holding pointers to its data. It is a *run of one tree*,
//! keyed by its own number: the `INODE_ITEM` first, then the names it has, then its extended
//! attributes, then its extents in file order. Everything about one file is contiguous in the
//! tree and everything about the filesystem is in the same tree as everything else, so reading
//! a file is one descent to its number and a walk forward from there.
//!
//! # A directory holds every entry twice, on purpose
//!
//! A `DIR_ITEM` is keyed by the hash of the entry's name, so [`lookup`](Reader::lookup) finds a
//! name in one descent. A `DIR_INDEX` is keyed by the entry's sequence number, so
//! [`read_dir`](Reader::read_dir) lists a directory in the order its entries were created. Both
//! records hold the same thing and this reader uses each for what it is keyed for.
//!
//! # A subvolume is a directory that is a different tree
//!
//! A directory entry whose location names a `ROOT_ITEM` rather than an inode is where a
//! subvolume is mounted, where that subvolume's backref names the entry, and stepping through
//! it means continuing in another tree entirely. Any other entry naming a subvolume, as a
//! snapshot keeps for a nested one, is an empty directory, a [`Node::stub`]. A walk crosses
//! those seams, so what it yields is every name in the filesystem rather than
//! every name in one tree — and [`Node::tree`] is what says which tree a node was found in,
//! because an inode number means nothing without it.
//!
//! This module does I/O, through the volume it owns.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek, Write};
use std::rc::Rc;

use crate::bad_ranges::{BadRange, BadRangeRead};
use crate::cache::BlockCache;
use crate::compress::Algorithm;
use crate::fidelity::Synthesis;
use crate::finding::{Deviation, Family, PassedDeviations, Severity};
use crate::mode;
use crate::number_set::NumberSet;
use crate::part::TreePart;
use crate::policy::MAX_PATH;
use crate::source::Metadata;
use crate::time::Timestamp;
use crate::tree::{Attributes, Bound, Child, FsTree, NodeKind, TreeEntry, TreeError, Usage};
use crate::xattr::Xattr;
use crate::{Limits, OpenOptions, ReadPolicy, Threads};

use super::decode;
use super::ondisk::{
    CSUM_FIELD_LEN, DirEntryType, DirItem, DiskKey, ExtentKind, FileExtentItem, IncompatFlags,
    InodeExtref, InodeItem, InodeRef, ItemType, RootFlags, RootItem, RootRef, extref_hash,
    for_each_packed, name_hash, objectid,
};
use super::scan::{
    Anomaly, Category, Scan, ScanReport, has_live_log, mirror_anomaly, owner_anomaly, tree_name,
    walk_anomaly,
};
use super::volume::{A_RECORD, Place, ReadError, RootChoice, TREE_BLOCK, TreeRoot, Volume};

mod unreached;
pub use unreached::{Unreached, UnreachedNode, UnreachedTop};

/// One inode of one subvolume: the tree it is in, the number it has there, and what it records.
///
/// **The pair is the identity.** An inode number is unique within a subvolume and no further,
/// so two subvolumes each have an inode 256 and they are different files. Every operation here
/// takes the pair, and a node handed to one taken out of another is a node from the wrong tree
/// rather than a coincidence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Node {
    /// Which subvolume's tree the inode lives in, by that subvolume's id.
    pub tree: u64,
    /// The inode number within that tree.
    pub inode: u64,
    /// What the inode records: mode, ownership, size, and the four times.
    pub item: InodeItem,
    /// Whether this is the empty directory standing where an entry names a subvolume linked
    /// somewhere else, which is the shape a snapshot of a subvolume holding nested ones has.
    ///
    /// Documented in `btrfs-subvolume(8)`: a snapshot is not recursive, and a subvolume nested
    /// in the one snapshotted appears in the snapshot as an empty directory. The snapshot keeps
    /// the entry naming it, and that subvolume's backref names the place it was created; an
    /// entry the backref does not name is this stub. The entry outlives the subvolume: where
    /// the nested subvolume has since been deleted, the filesystem holds no tree for the id
    /// the entry names, no backref names the entry, and it is this stub still. Observed: the
    /// pinned checker accepts a filesystem holding such an entry.
    ///
    /// A stub holds nothing, and its tree holds no inode for it: [`inode`](Self::inode) is the
    /// id of the subvolume the entry names, and [`item`](Self::item) is the directory holding
    /// the entry's, as a directory of mode 0755.
    pub stub: bool,
}

impl Node {
    /// The inode's ownership, permission bits and times, as the shared vocabulary carries
    /// them: the twelve bits below the file type, which the node's kind supplies, and the
    /// four times whole, `otime` as the birth time.
    #[must_use]
    pub fn metadata(&self) -> Metadata {
        Metadata {
            mode: (self.item.mode & 0o7777) as u16,
            uid: self.item.uid,
            gid: self.item.gid,
            atime: self.item.atime,
            ctime: self.item.ctime,
            mtime: self.item.mtime,
            btime: Some(self.item.otime),
        }
    }

    /// Whether the inode is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.item.mode_type() == MODE_DIR
    }

    /// Whether the inode is a regular file, which is the only kind that holds bytes to read.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        self.item.mode_type() == MODE_REG
    }

    /// Whether the inode is a symbolic link.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        self.item.mode_type() == MODE_LNK
    }
}

/// The `S_IFMT` value of a directory.
const MODE_DIR: u32 = mode::DIR as u32;
/// The `S_IFMT` value of a regular file.
const MODE_REG: u32 = mode::REG as u32;
/// The `S_IFMT` value of a symbolic link.
const MODE_LNK: u32 = mode::LNK as u32;

/// One entry of a directory, as it is stored.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Entry {
    /// The name, exactly as the bytes are stored. btrfs stores a name as a byte string and
    /// interprets no encoding, and neither does this.
    pub name: Vec<u8>,
    /// What the entry says it names, which the inode it points at says again.
    pub kind: DirEntryType,
    /// The key of what it names: an `INODE_ITEM` in the same tree, or a `ROOT_ITEM` where the
    /// entry is where a subvolume is mounted.
    pub location: DiskKey,
    /// The entry's sequence number in the directory, which is what it is ordered by. Zero for
    /// an entry read from the copy kept under its name's hash, which does not record it.
    pub index: u64,
}

impl Entry {
    /// Whether stepping through this entry means continuing in another tree.
    #[must_use]
    pub const fn is_subvolume(&self) -> bool {
        matches!(self.location.kind, ItemType::ROOT_ITEM)
    }
}

/// One subvolume of the filesystem: an independent tree of files, reachable as a directory of
/// another.
///
/// The top-level tree is one of these too. It is the one with no parent, and its
/// [`id`](Self::id) is the fixed number the format gives it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Subvolume {
    /// Its id, which is its tree's objectid and what a directory entry names it by.
    pub id: u64,
    /// Where its tree begins.
    pub root: TreeRoot,
    /// The inode its root directory has within its own tree.
    pub root_dir: u64,
    /// Whether it is read-only, which is what a snapshot taken for sending is.
    pub read_only: bool,
    /// Its own identity, which survives being sent elsewhere.
    pub uuid: [u8; 16],
    /// The subvolume this one was snapshotted from, all zeros where it was created outright.
    pub parent_uuid: [u8; 16],
    /// When it was created.
    pub otime: Timestamp,
    /// When an inode of it last changed. This and each time and identifier here is zero where
    /// the filesystem records none.
    pub ctime: Timestamp,
    /// The identity it had where it was sent from, for a subvolume received from elsewhere.
    pub received_uuid: [u8; 16],
    /// When it was sent, for one received from elsewhere.
    pub stime: Timestamp,
    /// When it was received.
    pub rtime: Timestamp,
    /// The subvolume it appears in, or [`None`] for the top-level tree, and for a subvolume
    /// whose own record of where it is linked leads to no entry naming it, or to one that does
    /// not read.
    pub parent: Option<u64>,
    /// The inode of the directory it appears in, within its parent's tree.
    pub parent_dir: u64,
    /// The name it appears under there, empty where it has no [`parent`](Self::parent).
    pub name: Vec<u8>,
}

/// One name a walk reached, and the node at it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalkEntry {
    /// Absolute path from the filesystem root, `/`-joined, always beginning with `/`. Empty
    /// for the root itself, which is the first entry a walk yields.
    pub path: Vec<u8>,
    /// The node at that path.
    pub node: Node,
}

/// A btrfs filesystem opened over a seekable source, read as files rather than as trees.
///
/// ```no_run
/// use ferrosys::btrfs::Reader;
///
/// let mut reader = Reader::open(std::fs::File::open("root.img")?)?;
/// let node = reader.lookup(b"/etc/hostname")?;
/// println!("{} bytes", node.item.size);
/// print!("{}", String::from_utf8_lossy(&reader.read_data(&node)?));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The [`Volume`] underneath stays reachable, because the two layers answer different
/// questions: which trees are there and does every block verify is the volume's, and what is at
/// this path is this.
pub struct Reader<R> {
    /// The part of the tree a walk through the shared surface is held to, where one was named.
    part: Option<TreePart>,
    volume: Volume<R>,
    subvolumes: Vec<Subvolume>,
    top: Subvolume,
    default_subvolume: u64,
    /// The subvolumes the root tree records as being deleted: no subvolume of the filesystem,
    /// and a tree that may be partly freed.
    being_deleted: BTreeSet<u64>,
    /// The subvolumes whose root item records no identifier of their own, being of the
    /// format's first form or last written by something that knew only that form.
    unidentified: BTreeSet<u64>,
    /// What is wrong with where each subvolume is linked and with the directory it begins at,
    /// as a lenient open met it. A strict open refuses the first.
    subvolume_faults: Vec<Anomaly>,
    /// The subvolumes no entry is linked to by the records of the link, which a lenient read
    /// enters at any entry naming one.
    adrift: BTreeSet<u64>,
    /// The subvolumes whose tree holds no root directory, which a lenient read reads as empty.
    rootless: BTreeSet<u64>,
    /// The sectors a lenient read handed out unvouched for, by logical address.
    unverified: BTreeMap<u64, UnverifiedData>,
    /// What a lenient read has said of each file's data among the deviations it passed, for
    /// each thing that is wrong with it: the words of the first sector it was met at, which
    /// every later sector of the file it is met at is kept in again.
    data_said: BTreeMap<(u64, u64, DataFault), Anomaly>,
    /// The files read last, by subvolume and inode, at most [`JUDGED`] of them with the newest at
    /// the end, and what the extent records of each and its inode disagree about.
    judged: Vec<((u64, u64), Vec<Uncovered>)>,
    /// What the compressed extents read last expand to, and whether each was held to the
    /// checksum tree. Only what a read met nothing wrong with is kept.
    expanded: BlockCache<Expanded, (Stream, bool)>,
}

/// How many compressed extents a reader holds the expansion of. A file read a small piece at a
/// time asks for one of them again and again, and one written into in places alternates between
/// the extent it was first written as and those written over it.
const EXPANDED: usize = 4;

/// What tells one compressed extent's stream from another: where it is stored, how long it is
/// there, and what a record says it is and expands to. Two records that agree on all of it
/// lead to one expansion.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Stream {
    logical: u64,
    stored: u64,
    declared: u64,
    compression: u8,
}

impl Stream {
    /// The stream a record of a regular extent leads to.
    fn of(item: &FileExtentItem) -> Self {
        Self {
            logical: item.disk_bytenr,
            stored: item.disk_num_bytes,
            declared: item.ram_bytes,
            compression: item.compression.to_u8(),
        }
    }
}

/// What a pass over the data of every file has found sound: snapshots share their extents, and
/// what one file's data is on the volume it is for each file that shares it.
///
/// Only what holds is kept. Data that does not is held to its checksum again for each file that
/// reaches it, so each is named.
struct Sound {
    /// The sectors that match the checksum recorded for them, by number: a bit apiece, for those
    /// a 32-bit number reaches. One past them is read each time.
    sectors: NumberSet,
    /// The streams that produce all their records declare, at most [`STREAMS`] of them. A record
    /// that declares another length, or names another encoding, leads to another stream.
    streams: HashSet<Stream>,
}

/// How many streams a pass keeps, which is those of 64 GiB of content in extents of the length
/// the format compresses in.
const STREAMS: usize = 1 << 19;

impl Sound {
    fn new() -> Self {
        Self {
            sectors: NumberSet::new(),
            streams: HashSet::new(),
        }
    }

    /// The number of the sector `logical` begins, or [`None`] where it begins none or one past
    /// those kept.
    fn number(logical: u64, sector: u64) -> Option<u32> {
        logical
            .is_multiple_of(sector)
            .then_some(logical / sector)
            .and_then(|number| u32::try_from(number).ok())
    }

    /// Add the whole sectors of `run`.
    fn add(&mut self, run: std::ops::Range<u64>, sector: u64) {
        let mut at = run.start;
        while run.end - at >= sector {
            if let Some(number) = Self::number(at, sector) {
                self.sectors.insert(number);
            }
            at += sector;
        }
    }

    /// Whether the sector at `logical` is held and lies inside a run ending at `end`. The end of
    /// a run that stops inside a sector is read as it is, against a checksum of its own.
    fn holds(&self, logical: u64, end: u64, sector: u64) -> bool {
        end - logical >= sector
            && Self::number(logical, sector).is_some_and(|number| self.sectors.contains(number))
    }

    /// Where the first sector of `run` that is not held begins, or the run's end.
    fn first_unheld(&self, run: std::ops::Range<u64>, sector: u64) -> u64 {
        let mut at = run.start;
        while at < run.end && self.holds(at, run.end, sector) {
            at += sector;
        }
        at
    }

    /// Where the first sector of `run` that is held begins, at most `window` bytes in, or the
    /// run's end.
    fn first_held(&self, run: std::ops::Range<u64>, sector: u64, window: u64) -> u64 {
        let end = run.end.min(run.start.saturating_add(window));
        let mut at = run.start;
        while at < end && !self.holds(at, run.end, sector) {
            at = at.saturating_add(sector);
        }
        at.min(end)
    }

    /// Whether the stream the regular extent of `item` leads to is held.
    fn expands(&self, item: &FileExtentItem) -> bool {
        self.streams.contains(&Stream::of(item))
    }

    /// Add the stream the regular extent of `item` leads to.
    fn add_stream(&mut self, item: &FileExtentItem) {
        if self.streams.len() < STREAMS {
            self.streams.insert(Stream::of(item));
        }
    }
}

/// What a compressed extent's stream expands to.
struct Expanded {
    /// The bytes, at the length the record declares, with zeros past the stream's own.
    bytes: Vec<u8>,
    /// How many of them the stream produced, or more where an inline record's went on past
    /// the length it declares.
    produced: usize,
}

/// How many files a reader remembers the verdict on, so a caller reading a few of them in turn
/// has the records of each read through once.
const JUDGED: usize = 16;

/// What the extent records of one file cover, gathered record by record in file order.
///
/// Two facts a filesystem keeps say whether a record is missing, which on its own reads as a
/// hole. An inode counts the bytes of its file that extents hold: a record of data written or
/// allocated ahead counts its length, an inline one its bytes, and a hole nothing. And without
/// the `no-holes` feature every hole has a record, so the records cover the file to its last
/// sector, an inline record the sector it is in. What lies past that sector is no part of the
/// file: space allocated ahead of its end may have records there with nothing between them and
/// it, and the pinned checker takes such a file. Observed of `mkfs.btrfs` 7.1 and of a Linux 7.1
/// driver, over files written, appended to, truncated both ways, punched, allocated ahead,
/// zeroed, cloned and compressed: both hold of every one, and the pinned checker rejects a file
/// either fails for.
struct Coverage {
    sector: u64,
    /// Whether the filesystem gives every hole a record.
    holes_recorded: bool,
    /// Where the records met so far end.
    end: u64,
    /// How many bytes they hold.
    held: u64,
    /// Where the first run no record covers begins.
    gap: Option<u64>,
}

/// One thing a file's inode and its extent records disagree about.
#[derive(Clone, Copy, Debug)]
enum Uncovered {
    /// The inode counts other bytes than the records hold.
    Bytes { recorded: u64, held: u64 },
    /// A run beginning here has no record.
    Gap { at: u64 },
}

impl Coverage {
    /// Whether the file an inode describes is one its records are held to: a regular file that a
    /// name or an open handle keeps. The extents of one with no link left are being freed.
    fn judges(item: &InodeItem) -> bool {
        item.mode_type() == MODE_REG && item.nlink > 0
    }

    fn new<R: Read + Seek>(volume: &Volume<R>) -> Self {
        let sb = volume.superblock();
        Self {
            sector: u64::from(sb.sectorsize).max(1),
            holes_recorded: !sb.incompat_flags.contains(IncompatFlags::NO_HOLES),
            end: 0,
            held: 0,
            gap: None,
        }
    }

    /// Take the record keyed at `at`.
    fn meet(&mut self, at: u64, item: &FileExtentItem) {
        self.reach(at);
        let covers = if item.kind.is_inline() {
            item.ram_bytes
        } else {
            item.num_bytes
        };
        if item.kind.is_inline() || !item.is_hole() {
            self.held = self.held.saturating_add(covers);
        }
        self.end = self.end.max(at.saturating_add(covers));
    }

    /// Note a gap where the sectors the records cover end before `to`.
    fn reach(&mut self, to: u64) {
        let covered = self.end.checked_next_multiple_of(self.sector);
        if self.holes_recorded && covered.is_some_and(|covered| covered < to) {
            self.gap = self.gap.or(covered);
        }
    }

    /// What `item`, the file's inode, and the records disagree about, every record met.
    fn faults(mut self, item: &InodeItem) -> Vec<Uncovered> {
        self.reach(item.size);
        let bytes = (item.nbytes != self.held).then_some(Uncovered::Bytes {
            recorded: item.nbytes,
            held: self.held,
        });
        let gap = self
            .gap
            .filter(|&at| at < item.size)
            .map(|at| Uncovered::Gap { at });
        gap.into_iter().chain(bytes).collect()
    }
}

impl Uncovered {
    /// The error it is of file `inode` in subvolume `tree`.
    fn of(self, tree: u64, inode: u64) -> ReadError {
        match self {
            Uncovered::Bytes { recorded, held } => ReadError::ExtentBytes {
                tree,
                inode,
                recorded,
                held,
            },
            Uncovered::Gap { at } => ReadError::BadExtent {
                tree,
                inode,
                at,
                fault: "no record covers it, and this filesystem gives every hole a record",
            },
        }
    }
}

/// What a lenient read goes on past in a file's data, each of which it says once of a file.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum DataFault {
    /// Bytes that do not match the checksum recorded for them, in every copy of them.
    Mismatch,
    /// Bytes no checksum is recorded for.
    Unrecorded,
    /// Bytes for which the record of their checksum does not read.
    Unread,
    /// Bytes whose first copy was passed over for a later one.
    ReadThrough,
}

/// One sector of a file's bytes that a lenient read handed out although the checksum tree
/// does not vouch for it.
///
/// A strict read stops at such a sector. A lenient one hands the bytes out as they are on the
/// volume, which may be all that is left of the file, and keeps this record of each so a caller
/// can say which bytes it has no assurance of: [`Reader::unverified_data`]. The file itself is
/// among the deviations the reader passed, named once at the first such sector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct UnverifiedData {
    /// The subvolume holding the file whose read reached the sector.
    pub tree: u64,
    /// That file's inode number.
    pub inode: u64,
    /// The logical address the sector begins at.
    pub logical: u64,
    /// Whether a checksum is recorded for the sector and its bytes do not match it. Where
    /// this is `false`, the file is one whose data is checksummed, and none is recorded for
    /// the sector or the record of it does not read.
    pub mismatch: bool,
}

/// What the checksum tree has for a sector it does not vouch for.
enum Recorded {
    /// The checksum the sector's bytes do not match.
    Field(ChecksumField),
    /// None.
    Nothing,
    /// A record that does not read, and what reading it met.
    Unread(ReadError),
}

impl UnverifiedData {
    /// The error a strict read stops with at this sector.
    const fn refusal(&self) -> ReadError {
        if self.mismatch {
            ReadError::DataChecksum {
                logical: self.logical,
            }
        } else {
            ReadError::MissingDataChecksum {
                logical: self.logical,
            }
        }
    }
}

impl<R: Read + Seek> Reader<R> {
    /// This reader with a tree-block cache of `capacity` blocks. See
    /// [`Volume::with_cache_capacity`].
    #[cfg(test)]
    fn with_cache_capacity(mut self, capacity: usize) -> Self {
        self.volume = self.volume.with_cache_capacity(capacity);
        self
    }

    /// Open the filesystem at the start of `src`, strictly, with the default limits.
    ///
    /// # Errors
    ///
    /// See [`open_with`](Self::open_with).
    pub fn open(src: R) -> Result<Self, ReadError> {
        Self::open_with(src, &OpenOptions::new())
    }

    /// Open the filesystem `options.base` bytes into `src`.
    ///
    /// Opening reads the volume — every superblock copy, the bootstrap, and the chunk tree —
    /// and then the root tree, which is what says how many subvolumes there are and where each
    /// one's tree begins. The filesystem tree of the top-level subvolume is the view a path is
    /// resolved in.
    ///
    /// A filesystem holding a log tree is opened by a lenient read and refused by a strict one:
    /// the log holds the filesystem's last writes, this reader reads the trees committed
    /// before them, and a strict read answers only for a filesystem it read whole.
    ///
    /// Each subvolume is held to being where the filesystem says it is. The record it keeps of
    /// the entry it is linked by leads to an entry naming it, in both of the copies of the entry
    /// its directory keeps, the record its parent keeps says the same, its root item counts the
    /// one entry, its root item names the root of its tree, which the tree holds, as the
    /// directory a path into it continues at, and the subvolume it is linked from is reached
    /// from the top-level tree in turn. Where the first or the last does not hold, no path reaches
    /// what the subvolume holds, so a read that went on would hand back the filesystem without
    /// it and say nothing: a strict open refuses, and a lenient one keeps the fault, enters the
    /// subvolume at any entry naming it, and reads one with no root directory as empty. A copy
    /// of the entry that does not read is refused by a strict open in the words of what it
    /// failed on, and kept by a lenient one. A subvolume whose root item counts no entry, and
    /// which no entry links, is being deleted: no subvolume of the filesystem, and its tree is
    /// not read.
    ///
    /// # Errors
    ///
    /// Whatever [`Volume::open_with`] refuses, and [`ReadError::MissingTree`] where the root
    /// tree holds no record of the top-level filesystem tree. Under [`ReadPolicy::Strict`],
    /// [`ReadError::LiveLogTree`] where the superblock names a log tree,
    /// [`ReadError::BadSubvolume`] and [`ReadError::SubvolumeLinks`] where a subvolume is
    /// not where the filesystem says it is, and whatever a read of the entry it is linked by
    /// refuses.
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        Self::open_at(src, options, RootChoice::AsMounted)
    }

    /// [`open_with`](Self::open_with), through the root tree `root` chooses.
    ///
    /// Under [`RootChoice::Generation`] the subvolumes, the files and the checksums their data
    /// is held to are the ones the transaction of that generation left, as
    /// [`Volume::open_at`] reads them.
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with), and what [`Volume::open_at`] refuses a choice for.
    pub fn open_at(src: R, options: &OpenOptions, root: RootChoice) -> Result<Self, ReadError> {
        let mut volume = Volume::open_at(src, options, root)?;
        if has_live_log(&volume) {
            let log_root = volume.superblock().log_root;
            volume.pass(ReadError::LiveLogTree { log_root })?;
        }
        let Gathered {
            subvolumes,
            links,
            being_deleted,
            unreferenced,
            unidentified,
        } = read_subvolumes(&mut volume)?;
        let top = subvolumes
            .iter()
            .find(|sub| sub.id == objectid::FS_TREE)
            .cloned()
            .ok_or(ReadError::MissingTree {
                objectid: objectid::FS_TREE,
            })?;
        let default_subvolume = read_default_subvolume(&mut volume)?.unwrap_or(objectid::FS_TREE);
        let mut reader = Self {
            part: None,
            volume,
            subvolumes,
            top,
            default_subvolume,
            being_deleted,
            unidentified,
            subvolume_faults: Vec::new(),
            adrift: BTreeSet::new(),
            rootless: BTreeSet::new(),
            unverified: BTreeMap::new(),
            data_said: BTreeMap::new(),
            judged: Vec::new(),
            expanded: BlockCache::new(EXPANDED),
        };
        // Each entry and inode asked for here is only held to the root tree's account of it, and
        // read again by whoever is handed it.
        reader.unasked(|reader| {
            reader.settle_unreferenced(&links, &unreferenced)?;
            reader.settle_subvolumes(&links)
        })?;
        Ok(reader)
    }

    /// `read`, holding no record it reads to the ranges the reader was told are bad: for what
    /// checks one record against another and hands back nothing that rests on them.
    fn unasked<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        let asks = self.volume.ask(false);
        let out = read(self);
        self.volume.ask(asks);
        out
    }

    /// What `check` finds, which an answer already read is held to and takes nothing from, as
    /// [`unasked`](Self::unasked) reads it. A record that `check` cannot read is a deviation like
    /// any other it finds, so a lenient read keeps the answer, and gets [`None`] here. A source
    /// that fails is an error whatever the policy.
    fn checked<T>(
        &mut self,
        check: impl FnOnce(&mut Self) -> Result<T, ReadError>,
    ) -> Result<Option<T>, ReadError> {
        match self.unasked(check) {
            Ok(found) => Ok(Some(found)),
            Err(e) => self.pass_unread(e).map(|()| None),
        }
    }

    /// Go on past `err`, which stopped a read of a record that the answer can be given without,
    /// where the policy does. A source that fails is an error whatever the policy.
    fn pass_unread(&mut self, err: ReadError) -> Result<(), ReadError> {
        if Anomaly::of(&err).is_source_failure() {
            return Err(err);
        }
        self.volume.pass(err)
    }

    /// `pass`, over the filesystem as it stands: neither held to the ranges the reader was told
    /// are bad nor steered by them to another copy of anything.
    fn over_the_whole<T>(&mut self, pass: impl FnOnce(&mut Self) -> T) -> T {
        let aside = self.volume.put_list_aside();
        let out = pass(self);
        self.volume.take_list_back(aside);
        out
    }

    /// Hold a record of inode `inode` of subvolume `tree`, `what` in words, to having been read
    /// from none of the listed bytes, where `met` are those it was read from. `path` is where the
    /// read found the inode, where it knows, and `names` says that the record leads to a
    /// directory's names, so that some may be missing.
    fn hold_record_of(
        &mut self,
        (tree, inode): (u64, u64),
        what: &'static str,
        met: &[BadRange],
        path: Option<&[u8]>,
        names: bool,
    ) -> Result<(), ReadError> {
        self.volume.hold_listed(what, met, |err| {
            let missing = if names {
                crate::walk::NAMES_MISSING
            } else {
                ""
            };
            let detail = format!("{err}{missing}");
            Anomaly {
                category: Category::Item,
                tree: Some(tree),
                detail: match path {
                    Some(path) => crate::walk::said_of(path, &detail),
                    None => format!("{}: inode {inode}: {detail}", tree_name(tree)),
                },
                ..Anomaly::of(err)
            }
        })
    }

    /// Tell each subvolume in `unreferenced`, whose root item counts no reference to it, apart
    /// as being deleted or as linked.
    ///
    /// The count is of the entries linking the subvolume, and a subvolume being deleted is
    /// linked by none, its tree freed in the background (documented). So one whose own record
    /// of the entry it is linked by leads to an entry naming it is linked, and counted wrong,
    /// which [`settle_subvolumes`](Self::settle_subvolumes) holds it to; and the rest are being
    /// deleted, no subvolume of the filesystem, and their trees are not read. The pinned
    /// checker reports the first as a count that does not match (observed).
    fn settle_unreferenced(
        &mut self,
        links: &BTreeMap<u64, Links>,
        unreferenced: &BTreeSet<u64>,
    ) -> Result<(), ReadError> {
        for &id in unreferenced {
            let own = links.get(&id).map_or(&[][..], |links| links.own.as_slice());
            let mut linked = false;
            for link in own {
                match self.links_to(link, id) {
                    Ok(true) => {
                        linked = true;
                        break;
                    }
                    Ok(false) => {}
                    // As where a link is settled: a strict read refuses a copy of the entry
                    // that does not read, and a lenient one keeps it.
                    Err(e) => self.volume.pass(e)?,
                }
            }
            if !linked {
                self.subvolumes.retain(|sub| sub.id != id);
                self.being_deleted.insert(id);
            }
        }
        Ok(())
    }

    /// Hold every subvolume to being where `links` says it is, as
    /// [`open_with`](Self::open_with) says, and record each as linked by the entry that names
    /// it.
    ///
    /// A subvolume may keep more than one record of the kind, and the pinned checker accepts
    /// one that leads nowhere beside one that holds (observed), so the record taken is the one
    /// that leads to an entry naming the subvolume.
    fn settle_subvolumes(&mut self, links: &BTreeMap<u64, Links>) -> Result<(), ReadError> {
        for at in 0..self.subvolumes.len() {
            let id = self.subvolumes[at].id;
            // The root directory first, which every subvolume has and the top-level one is.
            // Every tree numbers its own alike, so a root item naming another directory opens
            // the subvolume part of the way down itself, and the rest of it is out of reach. A
            // lenient read enters at the tree's root.
            let root_dir = objectid::FIRST_FREE;
            if self.subvolumes[at].root_dir != root_dir {
                self.subvolumes[at].root_dir = root_dir;
                if id == objectid::FS_TREE {
                    self.top.root_dir = root_dir;
                }
                let fault = "its root item names another directory as the root of its tree";
                self.keep_fault(ReadError::BadSubvolume { tree: id, fault })?;
            }
            let fault = match self.inode_record(id, root_dir) {
                Ok(node) if node.is_dir() => None,
                Ok(_) => Some("its tree records its root directory as another kind of file"),
                Err(ReadError::MissingInode { .. }) => Some("its tree holds no root directory"),
                // A block that does not read is the fault of the read that reaches it, and a
                // read of this subvolume reaches this one.
                Err(_) => None,
            };
            if let Some(fault) = fault {
                self.rootless.insert(id);
                self.keep_fault(ReadError::BadSubvolume { tree: id, fault })?;
            }
            if id == objectid::FS_TREE {
                continue;
            }
            let none = Links::default();
            let links = links.get(&id).unwrap_or(&none);
            let mut held = None;
            let mut unread = false;
            for link in &links.own {
                match self.links_to(link, id) {
                    Ok(true) => {
                        held = Some(link);
                        break;
                    }
                    Ok(false) => {}
                    // A copy of the entry that does not read. A walk and a lookup each read
                    // only one of the two, so either may reach the subvolume through the other
                    // and find it linked nowhere: a strict read refuses here, and a lenient
                    // one keeps what it met and goes on.
                    Err(e) => {
                        self.volume.pass(e)?;
                        unread = true;
                    }
                }
            }
            let Some(link) = held else {
                if self.policy() == ReadPolicy::Lenient {
                    self.adrift.insert(id);
                }
                // What stopped the record from being followed is kept already.
                if unread {
                    continue;
                }
                let fault = if links.own.is_empty() {
                    "it keeps no record of the entry it is linked by"
                } else {
                    "the entry its own record says it is linked by does not name it"
                };
                self.keep_fault(ReadError::BadSubvolume { tree: id, fault })?;
                continue;
            };
            let sub = &mut self.subvolumes[at];
            (sub.parent, sub.parent_dir) = (Some(link.parent), link.dir);
            sub.name.clone_from(&link.name);
            if links.parents != [link.clone()] || links.count != 1 {
                self.keep_fault(ReadError::SubvolumeLinks { tree: id })?;
            }
        }
        self.settle_reach()
    }

    /// Hold every linked subvolume to being reached from the top-level tree, through the
    /// subvolumes it is linked from.
    ///
    /// Each subvolume's link names the subvolume it is in, and a path reaches it through that
    /// one's. Subvolumes linked from each other, and from nothing else, are each linked by an
    /// entry naming them, and no path reaches any of them: a read that went on would hand back
    /// the filesystem without them and say nothing. A strict open refuses, and a lenient one
    /// keeps a fault for each. A subvolume linked from one whose own link does not hold has
    /// that one's fault.
    fn settle_reach(&mut self) -> Result<(), ReadError> {
        // Whether each subvolume met so far is in a chain of links that ends in a loop.
        let mut looped: BTreeMap<u64, bool> = BTreeMap::from([(objectid::FS_TREE, false)]);
        let mut cut_off = Vec::new();
        for at in 0..self.subvolumes.len() {
            let mut chain = Vec::new();
            let mut on_chain = BTreeSet::new();
            let mut next = Some(self.subvolumes[at].id);
            let verdict = loop {
                let Some(id) = next else {
                    break false;
                };
                if let Some(&known) = looped.get(&id) {
                    break known;
                }
                if !on_chain.insert(id) {
                    break true;
                }
                chain.push(id);
                next = self.subvolume(id).and_then(|sub| sub.parent);
            };
            for id in chain {
                looped.insert(id, verdict);
                if verdict {
                    cut_off.push(id);
                }
            }
        }
        cut_off.sort_unstable();
        for id in cut_off {
            if self.policy() == ReadPolicy::Lenient {
                self.adrift.insert(id);
            }
            let fault = "it is linked from subvolumes no path from the top level reaches";
            self.keep_fault(ReadError::BadSubvolume { tree: id, fault })?;
        }
        Ok(())
    }

    /// Whether the entry `link` describes is there and names subvolume `id`, in both of the
    /// copies its directory keeps: the one a lookup finds by the name's hash, and the one a walk
    /// and a listing read at the entry's place in the directory, which is the place the record
    /// gives.
    fn links_to(&mut self, link: &Link, id: u64) -> Result<bool, ReadError> {
        if self.subvolume(link.parent).is_none() {
            return Ok(false);
        }
        let names_it = |entry: &Entry| entry.is_subvolume() && entry.location.objectid == id;
        let found = self
            .entries_named(link.parent, link.dir, &link.name)?
            .iter()
            .any(names_it);
        if !found {
            return Ok(false);
        }
        Ok(self
            .entries_at(link.parent, link.dir, link.sequence)?
            .iter()
            .any(|entry| entry.name == link.name && names_it(entry)))
    }

    /// Keep `fault`, a subvolume's, where the policy goes on past it.
    fn keep_fault(&mut self, fault: ReadError) -> Result<(), ReadError> {
        let kept = Anomaly::of(&fault);
        self.volume.pass(fault)?;
        self.subvolume_faults.push(kept);
        Ok(())
    }

    /// The subvolume of id `id`, where the filesystem has one.
    fn subvolume(&self, id: u64) -> Option<&Subvolume> {
        // The top-level one first and the rest in id order, as they are gathered.
        let nested = self
            .subvolumes
            .partition_point(|s| s.id == objectid::FS_TREE);
        if id == objectid::FS_TREE {
            return self.subvolumes[..nested].first();
        }
        let rest = &self.subvolumes[nested..];
        let at = rest.binary_search_by_key(&id, |sub| sub.id).ok()?;
        rest.get(at)
    }

    /// Every sector of file data this reader has handed out, under
    /// [`ReadPolicy::Lenient`], that the checksum tree does not vouch for, in address order.
    ///
    /// Empty under a strict read, which stops at the first such sector. At most
    /// [`Limits::max_findings`](crate::Limits::max_findings) are kept.
    pub fn unverified_data(&self) -> impl Iterator<Item = &UnverifiedData> {
        self.unverified.values()
    }

    /// The address space and the trees underneath, for the questions this layer does not ask.
    #[must_use]
    pub fn volume(&self) -> &Volume<R> {
        &self.volume
    }

    /// The same, for an operation that reads — walking a tree, fetching a block.
    pub fn volume_mut(&mut self) -> &mut Volume<R> {
        &mut self.volume
    }

    /// Give the volume back, and with it the source it was opened over.
    #[must_use]
    pub fn into_volume(self) -> Volume<R> {
        self.volume
    }

    /// How strictly this filesystem is being read.
    #[must_use]
    pub fn policy(&self) -> ReadPolicy {
        self.volume.policy()
    }

    /// The caps this read is held to.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.volume.limits()
    }

    /// Every subvolume the filesystem has, the top-level tree first and the rest in key order.
    #[must_use]
    pub fn subvolumes(&self) -> &[Subvolume] {
        &self.subvolumes
    }

    /// The subvolume a path is resolved in and a walk begins at: the top-level filesystem tree.
    #[must_use]
    pub fn top_level(&self) -> &Subvolume {
        &self.top
    }

    /// The subvolume the filesystem asks to be mounted at, which is the top-level tree unless
    /// something has changed it.
    ///
    /// A fact about the filesystem rather than a choice this reader makes: what is read here is
    /// always the whole tree from the top level down, subvolumes included, so nothing about a
    /// read depends on this. It is what a mount would do, reported.
    #[must_use]
    pub fn default_subvolume(&self) -> u64 {
        self.default_subvolume
    }

    /// The root directory of the top-level subvolume.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingInode`] where the tree holds no record of its own root directory.
    pub fn root(&mut self) -> Result<Node, ReadError> {
        let (tree, inode) = (self.top.id, self.top.root_dir);
        self.inode_reached(tree, inode, Some(b""))
    }

    /// One inode of one subvolume.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingTree`] where the filesystem has no such subvolume, and
    /// [`ReadError::MissingInode`] where that subvolume's tree holds no such inode. Under a
    /// strict read, [`ReadError::BadInodeType`] where the inode records no file type.
    pub fn inode(&mut self, tree: u64, inode: u64) -> Result<Node, ReadError> {
        let node = self.inode_record(tree, inode)?;
        if let Some(fault) = typeless(&node) {
            self.volume.pass(fault)?;
        }
        Ok(node)
    }

    /// One inode of one subvolume, as its record is.
    fn inode_record(&mut self, tree: u64, inode: u64) -> Result<Node, ReadError> {
        self.inode_reached(tree, inode, None)
    }

    /// [`inode_record`](Self::inode_record), for the inode found at `path`, where the read knows
    /// one.
    fn inode_reached(
        &mut self,
        tree: u64,
        inode: u64,
        path: Option<&[u8]>,
    ) -> Result<Node, ReadError> {
        let (data, met) = self.inode_data(tree, inode)?;
        let node = Node {
            tree,
            inode,
            item: InodeItem::read_from(&data)?,
            stub: false,
        };
        self.hold_record_of((tree, inode), "the inode", &met, path, node.is_dir())?;
        Ok(node)
    }

    /// The record of one inode of one subvolume, and what it takes in of the listed ranges.
    fn inode_data(&mut self, tree: u64, inode: u64) -> Result<(Vec<u8>, Vec<BadRange>), ReadError> {
        let root = self.tree_root(tree)?;
        let key = DiskKey::new(inode, ItemType::INODE_ITEM, 0);
        let found = self.volume.tree(root).find_exact_placed(key)?;
        let (found, place) = found.ok_or(ReadError::MissingInode { tree, inode })?;
        let met = self.volume.listed_in(place.at, found.data.len());
        Ok((found.data, met))
    }

    /// Every entry of a directory, in the order the directory stores them.
    ///
    /// The order is the `DIR_INDEX` one, which is the order the entries were created and what a
    /// readdir of the mounted filesystem yields. btrfs stores no `.` or `..` entry, so what
    /// comes back is the directory's own contents and nothing else.
    ///
    /// A record that does not frame as an entry is refused by a strict read. A lenient one keeps
    /// the fault and hands back every entry that frames: those ahead of the fault in its record,
    /// and those of the directory's other records.
    ///
    /// A block of the tree that does not read is refused by a strict read as well. A lenient one
    /// keeps the fault and hands back the entries of the directory's other blocks. An entry the
    /// block held is handed back too where the directory keeps its other copy in a block that
    /// reads, with an [`index`](Entry::index) of zero.
    ///
    /// A directory keeps each entry twice: under its place, which is the copy handed back, and
    /// under the hash of its name, which is the copy [`lookup`](Self::lookup) goes through. A
    /// strict read refuses a directory whose two copies of an entry are not one entry, since
    /// a path leads to one thing and a listing to another. A lenient read keeps each such entry
    /// among the deviations it passed.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotADirectory`] where the node is not one, whatever a walk of the tree
    /// refuses, and under a strict read [`ReadError::Parse`] where a record does not frame as
    /// entries and [`ReadError::EntryCopies`] where the two copies of an entry disagree.
    pub fn read_dir(&mut self, node: &Node) -> Result<Vec<Entry>, ReadError> {
        self.read_dir_at(node, None)
    }

    /// [`read_dir`](Self::read_dir), for the directory at `path`, where the read knows it.
    fn read_dir_at(&mut self, node: &Node, path: Option<&[u8]>) -> Result<Vec<Entry>, ReadError> {
        if !node.is_dir() {
            return Err(ReadError::NotADirectory { path: Vec::new() });
        }
        if node.stub {
            return Ok(Vec::new());
        }
        let entries = self.listed(node, path)?;
        // The other copies are what the listing is checked against. They give it a name only
        // where its own copy is in a block that does not read.
        self.checked(|reader| reader.hold_copies(node, &entries, path))?;
        Ok(entries)
    }

    /// Add to `entries`, the listing of directory `node` that went on past a block that does
    /// not read, each entry the directory keeps under its name's hash and the listing does not
    /// hold: the names whose listed copies were in that block. Such an entry's
    /// [`index`](Entry::index) is zero, since the copy under the hash does not record it.
    fn add_named(
        &mut self,
        node: &Node,
        path: Option<&[u8]>,
        entries: &mut Vec<Entry>,
    ) -> Result<(), ReadError> {
        let root = self.tree_root(node.tree)?;
        let from = DiskKey::first_of(node.inode, ItemType::DIR_ITEM);
        let until = DiskKey::new(node.inode, ItemType::DIR_ITEM, u64::MAX);
        let mut named = Vec::new();
        let (bad, mut met) = (self.volume.asked(), Vec::new());
        {
            let held: HashSet<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
            let said = names_missing((node.tree, node.inode), path);
            let walked = self.volume.tree(root).for_each_placed_within(
                (from, until),
                &said,
                |key, data, place| {
                    if key.objectid != node.inode || key.kind != ItemType::DIR_ITEM {
                        return false;
                    }
                    let had = named.len();
                    // A record that does not frame gives the entries ahead of the fault,
                    // and the listing's own check of the copies names it.
                    let _ = for_each_packed::<DirItem, _>(data, |head, tail| {
                        let (name, _) = head.split(tail);
                        if name_hash(name) == key.offset && !held.contains(name) {
                            named.push(Entry {
                                name: name.to_vec(),
                                kind: head.kind,
                                location: head.location,
                                index: 0,
                            });
                        }
                        true
                    });
                    if named.len() != had {
                        met.extend(bad.within(place.at, data.len() as u64));
                    }
                    true
                },
            );
            if let Err(e) = walked {
                self.pass_unread(e)?;
            }
        }
        self.hold_record_of((node.tree, node.inode), STORAGE, &met, path, true)?;
        entries.extend(named);
        Ok(())
    }

    /// Every entry of directory `node`, from the copies kept under their places. `path` is the
    /// directory's, where the read knows it.
    ///
    /// A listing that goes on past a block that does not read holds the entries of its other
    /// blocks, and those of the copies kept under each name's hash that it does not hold
    /// ([`add_named`](Self::add_named)).
    fn listed(&mut self, node: &Node, path: Option<&[u8]>) -> Result<Vec<Entry>, ReadError> {
        let root = self.tree_root(node.tree)?;
        let from = DiskKey::first_of(node.inode, ItemType::DIR_INDEX);
        let until = DiskKey::new(node.inode, ItemType::DIR_INDEX, u64::MAX);
        let mut entries = Vec::new();
        let mut failure = None;
        let (bad, mut met) = (self.volume.asked(), Vec::new());
        let before = self.volume.lost_passed();
        let said = names_missing((node.tree, node.inode), path);
        self.volume.tree(root).for_each_placed_within(
            (from, until),
            &said,
            |key, data, place| {
                if key.objectid != node.inode || key.kind != ItemType::DIR_INDEX {
                    return false;
                }
                met.extend(bad.within(place.at, data.len() as u64));
                // A `DIR_INDEX` key is one entry, so an item holding more than one record is
                // a filesystem saying two entries have one sequence number. Framed the same
                // way regardless, and every record kept: dropping the second would hide a
                // name rather than report it.
                let framed = for_each_packed::<DirItem, _>(data, |head, tail| {
                    let (name, _) = head.split(tail);
                    entries.push(Entry {
                        name: name.to_vec(),
                        kind: head.kind,
                        location: head.location,
                        index: key.offset,
                    });
                    true
                });
                if let Err(e) = framed {
                    failure.get_or_insert(e.into());
                }
                true
            },
        )?;
        self.hold_record_of((node.tree, node.inode), STORAGE, &met, path, true)?;
        if let Some(fault) = failure {
            self.volume.pass(fault)?;
        }
        if self.volume.lost_passed() != before {
            self.add_named(node, path, &mut entries)?;
        }
        Ok(entries)
    }

    /// Hold each of `entries`, which directory `dir` lists, to the copy of it kept under its
    /// name's hash, and each of those copies to being listed.
    ///
    /// The copies are the items beside the listing's in the same tree, so this is one more pass
    /// over records of the directory's own, and holds only the entries that disagree. A copy in
    /// a block that does not read is one nothing says is missing: the pass goes on past the
    /// block, and says of the directory at `path` that names may be.
    fn hold_copies(
        &mut self,
        dir: &Node,
        entries: &[Entry],
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        let root = self.tree_root(dir.tree)?;
        // Where each name is listed, or [`None`] for one listed more than once: which of its
        // entries a copy belongs to is then no question, and whoever reads the listing holds
        // its names to being distinct.
        let mut places: HashMap<&[u8], Option<usize>> = HashMap::with_capacity(entries.len());
        for (at, entry) in entries.iter().enumerate() {
            places
                .entry(&entry.name)
                .and_modify(|place| *place = None)
                .or_insert(Some(at));
        }
        let mut found = vec![false; entries.len()];
        let mut faults: Vec<ReadError> = Vec::new();
        let mut failure = None;
        let from = DiskKey::first_of(dir.inode, ItemType::DIR_ITEM);
        let until = DiskKey::new(dir.inode, ItemType::DIR_ITEM, u64::MAX);
        let before = self.volume.lost_passed();
        let said = names_missing((dir.tree, dir.inode), path);
        self.volume
            .tree(root)
            .for_each_placed_within((from, until), &said, |key, data, _| {
                if key.objectid != dir.inode || key.kind != ItemType::DIR_ITEM {
                    return false;
                }
                let framed = for_each_packed::<DirItem, _>(data, |head, tail| {
                    let (name, _) = head.split(tail);
                    // An entry under another name's hash is one no lookup finds.
                    if name_hash(name) != key.offset {
                        return true;
                    }
                    let fault = match places.get(name) {
                        None => Some(FOUND_NOT_LISTED),
                        Some(None) => None,
                        Some(&Some(at)) => {
                            found[at] = true;
                            let listed = &entries[at];
                            (listed.location != head.location || listed.kind != head.kind)
                                .then_some(NAMES_TWO_THINGS)
                        }
                    };
                    faults.extend(fault.map(|fault| entry_copies(dir, name, fault)));
                    true
                });
                if let Err(e) = framed {
                    failure.get_or_insert(ReadError::from(e));
                }
                true
            })?;
        // A copy that was in a block the walk went on past is one nothing says is missing.
        let whole = self.volume.lost_passed() == before;
        for (at, entry) in entries.iter().enumerate() {
            if whole && !found[at] && places.get(entry.name.as_slice()) == Some(&Some(at)) {
                faults.push(entry_copies(dir, &entry.name, LISTED_NOT_FOUND));
            }
        }
        for fault in failure.into_iter().chain(faults) {
            self.volume.pass(fault)?;
        }
        Ok(())
    }

    /// The node at `path`, resolved from the root of the top-level subvolume, expanding every
    /// symbolic link along the way including one in the last component.
    ///
    /// Each component is found through the `DIR_ITEM` keyed by the hash of its name, and held to
    /// the copy its directory lists at the place the inode records, so a resolution costs a few
    /// descents per component rather than a listing per directory. A component naming a subvolume
    /// continues in that subvolume's tree where the subvolume's backref names that entry, which is
    /// what makes a path across a subvolume boundary one path. Any other entry naming one is an
    /// empty directory, a [`Node::stub`].
    ///
    /// A `..` component ascends to the directory the resolution descended from, staying at the
    /// root where there is nothing to ascend to — so it crosses back out of a subvolume the
    /// way it came in, and nothing outside the filesystem can be named.
    ///
    /// Resolution follows at most [`MAX_SYMLINK_HOPS`](crate::MAX_SYMLINK_HOPS) links, so
    /// a cycle terminates. A link whose target begins with `/` restarts at the top-level
    /// subvolume's root; one that does not continues from the directory holding the link.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] where no such name exists, [`ReadError::NotADirectory`] where a
    /// component names something a name cannot be looked up in, and
    /// [`ReadError::SymlinkLoop`] where the resolution follows too many links.
    pub fn lookup(&mut self, path: &[u8]) -> Result<Node, ReadError> {
        self.resolve(path, true)
    }

    /// The node at `path`, expanding symbolic links in every component *except* the last — so a
    /// path naming a link yields the link and not what it points at. Otherwise as
    /// [`lookup`](Self::lookup).
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup).
    pub fn lookup_no_follow(&mut self, path: &[u8]) -> Result<Node, ReadError> {
        self.resolve(path, false)
    }

    /// Walk `path` component by component from the root, expanding symbolic links.
    ///
    /// `follow_final` decides whether a link in the last component is expanded; the ones before
    /// it always are, because a path cannot continue through a link without going where it
    /// points. A distribution's root filesystem is the case that makes this obligatory rather
    /// than a nicety: `/bin`, `/lib`, and `/sbin` are links to directories under `/usr` on every
    /// current one, so a resolver that stopped at a link would find nothing under any of them.
    fn resolve(&mut self, path: &[u8], follow_final: bool) -> Result<Node, ReadError> {
        crate::resolve::drive(self, path, follow_final)
    }

    /// The entry of `dir` named `name`, or [`None`] where the directory holds no such name.
    ///
    /// The entry is found by the name's hash, which is one descent. Where two are found by one
    /// name the directory disagrees with itself about what the name is: a strict read refuses
    /// it, as a listing and a walk refuse a name listed twice, and a lenient read answers with
    /// the one the directory lists first, which is the one they keep. A lenient read answers from
    /// the listing as well where the item under the hash does not read, and where the name is
    /// not found by its hash and the directory lists it.
    ///
    /// # Errors
    ///
    /// Whatever a descent refuses, [`ReadError::RepeatedName`] under a strict read where two
    /// entries are found by the name, [`ReadError::EntryCopies`] under one where the directory
    /// lists the name as something else or not at all, and [`ReadError::Parse`] where an item under
    /// the name's own hash does not frame as entries.
    pub fn find_entry(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Entry>, ReadError> {
        if dir.stub {
            return Ok(None);
        }
        let mut found = match self.entries_named(dir.tree, dir.inode, name) {
            Ok(found) => found,
            Err(e) => {
                self.pass_unread(e)?;
                return self.find_listed(dir, name);
            }
        };
        if found.is_empty() && self.volume.policy() == ReadPolicy::Lenient {
            let listed = self.find_listed(dir, name)?;
            if listed.is_some() {
                self.volume
                    .pass(entry_copies(dir, name, LISTED_NOT_FOUND))?;
            }
            return Ok(listed);
        }
        if found.len() > 1 {
            self.volume.pass(ReadError::RepeatedName {
                tree: dir.tree,
                directory: dir.inode,
                name: name.to_vec(),
            })?;
            let listed = self.read_dir(dir)?.into_iter().find(|e| e.name == name);
            if listed.is_some() {
                return Ok(listed);
            }
        }
        found.truncate(1);
        let found = found.pop();
        if let Some(entry) = &found
            && let Some(Some(fault)) = self.checked(|reader| reader.copy_fault(dir, entry))?
        {
            self.volume.pass(entry_copies(dir, name, fault))?;
        }
        Ok(found)
    }

    /// The entry directory `dir` lists first under `name`, or [`None`] where it lists none.
    fn find_listed(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Entry>, ReadError> {
        let listed = self.listed(dir, None)?;
        Ok(listed.into_iter().find(|entry| entry.name == name))
    }

    /// What is wrong with how directory `dir` lists `entry`, which was found by its name, or
    /// [`None`] where the listing holds the same entry.
    ///
    /// The copy found by name does not say which place the listing keeps it at. The inode it
    /// names does, in its own record of the name, so agreement costs a descent for that record
    /// and one for the place. The directory is read through only where that finds no agreement,
    /// and for a subvolume, whose record of its name is in another tree.
    fn copy_fault(&mut self, dir: &Node, entry: &Entry) -> Result<Option<&'static str>, ReadError> {
        let same = |listed: &Entry| {
            listed.name == entry.name
                && listed.location == entry.location
                && listed.kind == entry.kind
        };
        if entry.location.kind == ItemType::INODE_ITEM {
            for place in self.places_of(dir.tree, dir.inode, entry)? {
                if self
                    .entries_at(dir.tree, dir.inode, place)?
                    .iter()
                    .any(same)
                {
                    return Ok(None);
                }
            }
        }
        let mut fault = Some(FOUND_NOT_LISTED);
        for listed in self.listed(dir, None)? {
            if same(&listed) {
                return Ok(None);
            }
            if listed.name == entry.name {
                fault = Some(NAMES_TWO_THINGS);
            }
        }
        Ok(fault)
    }

    /// The places in directory `dir` of `tree` at which the inode `entry` names records having
    /// the entry's name. One, where the records are sound.
    fn places_of(&mut self, tree: u64, dir: u64, entry: &Entry) -> Result<Vec<u64>, ReadError> {
        let inode = entry.location.objectid;
        let root = self.tree_root(tree)?;
        let mut places = Vec::new();
        // The record kept beside the inode, and the extended one a full record spills into,
        // which is under a hash of the directory and the name. One that does not frame says
        // nothing here: a scan reports it, and the listing is what the entry is held to.
        let beside = DiskKey::new(inode, ItemType::INODE_REF, dir);
        if let Some(found) = self.volume.tree(root).find_exact(beside)? {
            let _ = for_each_packed::<InodeRef, _>(&found.data, |head, name| {
                if name == entry.name {
                    places.push(head.index);
                }
                true
            });
        }
        if places.is_empty() {
            let hash = extref_hash(dir, &entry.name);
            let extended = DiskKey::new(inode, ItemType::INODE_EXTREF, hash);
            if let Some(found) = self.volume.tree(root).find_exact(extended)? {
                let _ = for_each_packed::<InodeExtref, _>(&found.data, |head, name| {
                    if head.parent_objectid == dir && name == entry.name {
                        places.push(head.index);
                    }
                    true
                });
            }
        }
        Ok(places)
    }

    /// Every entry found by `name` in directory `dir` of `tree`, through the copies keyed by
    /// the name's hash.
    fn entries_named(&mut self, tree: u64, dir: u64, name: &[u8]) -> Result<Vec<Entry>, ReadError> {
        let key = DiskKey::new(dir, ItemType::DIR_ITEM, name_hash(name));
        // The hashed copy of an entry does not carry its sequence number; the indexed copy is
        // keyed by it. A caller that needs the order asks `read_dir`, which reads the copy that
        // has it.
        let mut entries = self.entries_keyed(tree, key, 0)?;
        entries.retain(|entry| entry.name == name);
        Ok(entries)
    }

    /// Every entry directory `dir` of `tree` lists at place `index`, through the copy keyed by
    /// it. One, where the directory describes itself consistently.
    fn entries_at(&mut self, tree: u64, dir: u64, index: u64) -> Result<Vec<Entry>, ReadError> {
        let key = DiskKey::new(dir, ItemType::DIR_INDEX, index);
        self.entries_keyed(tree, key, index)
    }

    /// Every entry the directory item of `tree` keyed `key` holds, each given `index` as its
    /// place, and none where the tree holds no such item.
    fn entries_keyed(
        &mut self,
        tree: u64,
        key: DiskKey,
        index: u64,
    ) -> Result<Vec<Entry>, ReadError> {
        let root = self.tree_root(tree)?;
        let Some((found, place)) = self.volume.tree(root).find_exact_placed(key)? else {
            return Ok(Vec::new());
        };
        let met = self.volume.listed_in(place.at, found.data.len());
        self.hold_record_of((tree, key.objectid), STORAGE, &met, None, true)?;
        let mut entries = Vec::new();
        for_each_packed::<DirItem, _>(&found.data, |head, tail| {
            let (name, _) = head.split(tail);
            entries.push(Entry {
                name: name.to_vec(),
                kind: head.kind,
                location: head.location,
                index,
            });
            true
        })?;
        Ok(entries)
    }

    /// The node an entry of `dir` names, crossing into another subvolume where it names one.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingInode`] where it names an inode its tree does not hold, and
    /// [`ReadError::BadDirEntry`] where it names neither an inode nor a subvolume. Under a
    /// strict read, [`ReadError::EntryType`] where the entry records another file type than the
    /// inode, or than a directory where it names a subvolume, and [`ReadError::BadInodeType`]
    /// where the inode records none.
    pub fn step(&mut self, dir: &Node, entry: &Entry) -> Result<Node, ReadError> {
        self.at_location(dir, &entry.name, entry.kind, entry.location, &entry.name)
    }

    /// Every extended attribute of a node, in the order the tree holds them.
    ///
    /// The values are the boundary form — what `getxattr` would have returned — which is what
    /// btrfs stores, so nothing is decoded on the way out. POSIX ACLs are `system.posix_acl_*`
    /// attributes holding the bytes [`Acl::encode`](crate::Acl::encode) produces, like every
    /// other value here.
    ///
    /// A record that does not frame as a name and a value is refused by a strict read. A
    /// lenient one keeps the fault and hands back every attribute that frames: those ahead of
    /// the fault in its record, and those of the node's other records.
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] where the source fails. Under a strict read, whatever else a walk of the
    /// tree refuses, and [`ReadError::BadXattr`] where a record does not frame as a name and a
    /// value.
    pub fn xattrs(&mut self, node: &Node) -> Result<Vec<Xattr>, ReadError> {
        if node.stub {
            return Ok(Vec::new());
        }
        let root = self.tree_root(node.tree)?;
        let from = DiskKey::first_of(node.inode, ItemType::XATTR_ITEM);
        let until = DiskKey::new(node.inode, ItemType::XATTR_ITEM, u64::MAX);
        let mut out = Vec::new();
        let mut failure = None;
        let (listed, mut met) = (self.volume.asked(), Vec::new());
        let walked =
            self.volume
                .tree(root)
                .for_each_placed_until((from, until), |key, data, place| {
                    if key.objectid != node.inode || key.kind != ItemType::XATTR_ITEM {
                        return false;
                    }
                    met.extend(listed.within(place.at, data.len() as u64));
                    let framed = for_each_packed::<DirItem, _>(data, |head, tail| {
                        let (name, value) = head.split(tail);
                        out.push(Xattr {
                            name: name.to_vec(),
                            value: value.to_vec(),
                        });
                        true
                    });
                    if framed.is_err() {
                        failure.get_or_insert(ReadError::BadXattr {
                            tree: node.tree,
                            inode: node.inode,
                        });
                    }
                    true
                });
        let what = "an extended attribute";
        self.hold_record_of((node.tree, node.inode), what, &met, None, false)?;
        if let Err(e) = walked {
            // A tree block that does not read is the file's loss of what is in it, and of
            // nothing else.
            let anomaly = Anomaly::of(&e);
            if anomaly.is_source_failure() || self.policy().is_fatal(anomaly.severity) {
                return Err(e);
            }
            self.volume.note(&Anomaly {
                tree: Some(node.tree),
                detail: format!(
                    "{}: inode {}: {e}; the attributes that do not read are left out",
                    tree_name(node.tree),
                    node.inode
                ),
                ..anomaly
            });
        }
        if let Some(fault) = failure {
            self.volume.pass(fault)?;
        }
        Ok(out)
    }

    /// Fill `buf` from `offset` in a regular file, returning how many bytes were placed.
    ///
    /// A short fill means the file ends there. A run the file never had written — a hole, or a
    /// preallocated extent nothing has been put in — reads back as zeros, which is what it is.
    ///
    /// **A file's extent records are held to its inode first**, once for each file read in turn:
    /// to the bytes the inode counts in extents, and, where the filesystem records its holes, to
    /// covering every run of the file. A record that is missing reads as a hole where nothing
    /// holds the file to more, so a strict read refuses the file and a lenient one keeps the
    /// fault.
    ///
    /// A node that is not a regular file holds no bytes and yields none: a directory's storage
    /// is its entries and a device node's is a pair of numbers, and handing either back as
    /// contents would be a record read as data.
    ///
    /// **Every sector read from a data extent is held to the checksum the filesystem recorded
    /// for it**, in the algorithm the superblock names, before a byte of it is handed out.
    /// The checksums cover the bytes on the volume, so a compressed extent is held to them
    /// before it is expanded. A file whose inode carries
    /// [`NODATASUM`](super::ondisk::InodeFlags::NODATASUM) has none recorded and is read as it
    /// is. Under [`ReadPolicy::Strict`] a sector that does not match, or that has no checksum
    /// where its file is checksummed, stops the read. Under [`ReadPolicy::Lenient`] the bytes
    /// are handed out as the volume holds them and the sector is kept in
    /// [`unverified_data`](Self::unverified_data).
    ///
    /// # Errors
    ///
    /// [`ReadError::BadExtent`] where an extent record does not describe a run of the file, and
    /// under a strict read where a run has none on a filesystem that records its holes,
    /// [`ReadError::ExtentBytes`] under a strict read where the records do not hold the bytes the
    /// inode counts, [`ReadError::UnsupportedCompression`] where its bytes are stored in a form
    /// this build does not decode, [`ReadError::DataChecksum`] and
    /// [`ReadError::MissingDataChecksum`] under a strict read, and whatever reading the tree or the
    /// data refuses.
    pub fn read_into(
        &mut self,
        node: &Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.volume.passed_deviations_mut().begin_content();
        self.fill_content(node, offset, buf)
    }

    /// [`read_into`](Self::read_into), as one part of a read of the file already begun.
    fn fill_content(
        &mut self,
        node: &Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        if !node.is_file() && !node.is_symlink() {
            return Ok(0);
        }
        let size = node.item.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        self.hold_storage(node)?;
        let out = &mut buf[..want];
        // Everything the extents do not cover is a hole, so the answer starts as zeros and
        // what is read overwrites them. A record that covers nothing therefore leaves the
        // right bytes rather than whatever the caller's buffer held.
        out.fill(0);
        // What an earlier read was kept from is no part of this one.
        self.volume.take_refused();
        let filled = self.fill_from_records(node, offset, out);
        if filled.is_err() {
            // The records are in a tree block that does not read, so what stands for all that was
            // asked for is owed to the listed bytes under it.
            let met = self.volume.take_refused();
            self.volume
                .hold_made(TREE_BLOCK, met, offset, want as u64)?;
        }
        filled?;
        Ok(want)
    }

    /// Fill `out`, which is zeros, with what the extent records of the file `node` give it from
    /// `offset` on.
    fn fill_from_records(
        &mut self,
        node: &Node,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), ReadError> {
        let want = out.len() as u64;
        let end = offset + want;
        // The inode says how long the file is and which extent records are its own. A link's
        // was held to the list where the link was reached, and a link holds no content.
        if node.is_file() && !self.volume.listed().is_empty() {
            let (_, met) = self.inode_data(node.tree, node.inode)?;
            self.volume.hold_made("the inode", met, offset, want)?;
        }
        let records = self.extent_records(node, offset, end)?;
        for (n, record) in records.iter().enumerate() {
            // How far a record goes is in the record, so one in a listed byte leaves in doubt all
            // that is ahead of the next.
            let from = record.at.max(offset);
            let until = records.get(n + 1).map_or(end, |next| next.at.min(end));
            if from < until {
                let met = self.volume.listed_in(record.place.at, record.head());
                self.volume.hold_made(EXTENT, met, from, until - from)?;
            }
            self.place_extent(node, record, offset, out)?;
        }
        Ok(())
    }

    /// Hold the extent records of the file `node` to its inode, as [`Coverage`] judges them.
    ///
    /// The records are read through once and what is wrong with them is kept for the reads of
    /// the same file that follow, each of which goes on past it again. A record or a block that
    /// does not read leaves the file unjudged here: the read that needs it says so.
    fn hold_storage(&mut self, node: &Node) -> Result<(), ReadError> {
        if !Coverage::judges(&node.item) {
            return Ok(());
        }
        let file = (node.tree, node.inode);
        if !self.judged.iter().any(|(held, _)| *held == file) {
            let root = self.tree_root(node.tree)?;
            let mut coverage = Coverage::new(&self.volume);
            let mut whole = true;
            let from = DiskKey::first_of(node.inode, ItemType::EXTENT_DATA);
            // Each record is read again by the read it is a part of.
            let asks = self.volume.ask(false);
            let walked = self
                .volume
                .tree(root)
                .for_each_item_from(from, |key, data| {
                    if key.objectid != node.inode || key.kind != ItemType::EXTENT_DATA {
                        return false;
                    }
                    match FileExtentItem::read_from(data) {
                        Ok(item) => coverage.meet(key.offset, &item),
                        Err(_) => whole = false,
                    }
                    whole
                });
            self.volume.ask(asks);
            let faults = if whole && walked.is_ok() {
                coverage.faults(&node.item)
            } else {
                Vec::new()
            };
            if self.judged.len() == JUDGED {
                self.judged.remove(0);
            }
            self.judged.push((file, faults));
        }
        let faults = self
            .judged
            .iter()
            .find(|(held, _)| *held == file)
            .map_or_else(Vec::new, |(_, faults)| faults.clone());
        for fault in faults {
            self.volume.pass(fault.of(node.tree, node.inode))?;
        }
        Ok(())
    }

    /// Every byte of a regular file or a symbolic link's target, gathered into memory, and
    /// nothing for a node of any other kind.
    ///
    /// Held to [`Limits::max_file_bytes`](crate::Limits::max_file_bytes), which defaults to no
    /// cap: a file's declared length is a number an image supplies, and a hole reads back as
    /// zeros, so an inode claiming a terabyte and mapping nothing costs a terabyte of them.
    /// Behind the caller's cap sits the machine's: a buffer no allocation can represent is
    /// refused with the same error, and one the allocator has no room for is an I/O failure
    /// of kind [`OutOfMemory`](std::io::ErrorKind::OutOfMemory).
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where the file is longer than that cap, [`ReadError::Io`]
    /// where there is no memory for it, and whatever [`read_into`](Self::read_into) refuses.
    pub fn read_data(&mut self, node: &Node) -> Result<Vec<u8>, ReadError> {
        // Asked before the size is, since no other kind of node's size is the length of
        // anything a read yields.
        if !node.is_file() && !node.is_symlink() {
            return Ok(Vec::new());
        }
        let size = node.item.size;
        // The declared size is a number the image supplies. The caller's cap defaults to
        // trusting it, but a buffer is addressed in `isize`, so a size past that bound has no
        // allocation to trust it into.
        let cap = self.limits().max_file_bytes.min(isize::MAX as u64);
        if size > cap {
            return Err(ReadError::FileTooLarge {
                tree: node.tree,
                inode: node.inode,
                size,
                cap,
            });
        }
        self.read_whole(node)
    }

    /// Every byte `node` holds, gathered into a buffer of the length its inode declares, which
    /// the caller has bounded.
    fn read_whole(&mut self, node: &Node) -> Result<Vec<u8>, ReadError> {
        self.volume.passed_deviations_mut().begin_content();
        let mut out = crate::io::file_buffer(node.item.size)?;
        let mut at = 0usize;
        while at < out.len() {
            let placed = self.fill_content(node, at as u64, &mut out[at..])?;
            if placed == 0 {
                break;
            }
            at += placed;
        }
        out.truncate(at);
        Ok(out)
    }

    /// Stream a regular file's bytes to `out`, returning how many were written.
    ///
    /// Bounded by a fixed buffer rather than by the file, so a file far larger than memory
    /// streams through. The same [`Limits::max_file_bytes`](crate::Limits::max_file_bytes)
    /// cap applies as to [`read_data`](Self::read_data), checked before a byte is written:
    /// what the cap expresses is distrust of the declared length, and a stream writes every
    /// byte that length claims — a hole reads back as zeros — as surely as a buffer holds them.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where the file is longer than that cap, whatever
    /// [`read_into`](Self::read_into) refuses, and [`ReadError::Io`] where the destination
    /// could not be written.
    pub fn read_data_to(&mut self, node: &Node, mut out: impl Write) -> Result<u64, ReadError> {
        let size = node.item.size;
        let cap = self.limits().max_file_bytes;
        if size > cap {
            return Err(ReadError::FileTooLarge {
                tree: node.tree,
                inode: node.inode,
                size,
                cap,
            });
        }
        self.volume.passed_deviations_mut().begin_content();
        // As much as the file holds, up to the buffer's size: most files are far smaller than it.
        let mut buf = vec![0u8; size.min(STREAM_BUFFER as u64) as usize];
        let mut at = 0u64;
        loop {
            let placed = self.fill_content(node, at, &mut buf)?;
            if placed == 0 {
                return Ok(at);
            }
            out.write_all(&buf[..placed])?;
            at += placed as u64;
        }
    }

    /// A symbolic link's target, exactly as the filesystem records it.
    ///
    /// A link's target is its contents, and btrfs stores it as an inline extent — so this is a
    /// whole-file read with the length the inode declares, and nothing here resolves what comes
    /// back. A target longer than any path is refused rather than read: a link's length has a
    /// ceiling a file's does not, so a crafted one is never an allocation. That ceiling is the
    /// bound, and [`Limits::max_file_bytes`](crate::Limits::max_file_bytes), which is a
    /// caller's for the contents of files, does not reach a target.
    ///
    /// A target is a path, and no path holds a NUL. A strict read refuses a target holding
    /// one, and a lenient one answers the bytes ahead of it and keeps the fault. One beginning
    /// with a NUL leaves no target to answer, and is refused under either policy.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotASymlink`] where the node is not one, [`ReadError::FileTooLarge`] where
    /// its target is longer than `PATH_MAX`, [`ReadError::BadLinkTarget`] where it holds a NUL,
    /// and whatever reading its bytes refuses.
    pub fn link_target(&mut self, node: &Node) -> Result<Vec<u8>, ReadError> {
        if !node.is_symlink() {
            return Err(ReadError::NotASymlink {
                tree: node.tree,
                inode: node.inode,
            });
        }
        if node.item.size > MAX_PATH as u64 {
            return Err(ReadError::FileTooLarge {
                tree: node.tree,
                inode: node.inode,
                size: node.item.size,
                cap: MAX_PATH as u64,
            });
        }
        let (target, fault) = self.stored_target(node)?;
        match fault {
            Some(fault) if target.is_empty() => return Err(fault),
            Some(fault) => self.volume.pass(fault)?,
            None => {}
        }
        Ok(target)
    }

    /// The target symbolic link `node` stores, up to the first NUL in it, and the fault where
    /// there is one. The link is one whose length is bounded already.
    fn stored_target(&mut self, node: &Node) -> Result<(Vec<u8>, Option<ReadError>), ReadError> {
        let read = self.read_whole(node);
        // What the read took from listed bytes is the target, and no part of a file's content.
        let what = "the link's target";
        let passed = self.volume.passed_deviations_mut();
        let from = passed.content_from().cloned();
        passed.begin_content();
        let mut target = read.map_err(|err| match err {
            ReadError::BadRange(read) => ReadError::BadRange(BadRangeRead { what, ..read }),
            other => other,
        })?;
        let link = (node.tree, node.inode);
        self.hold_record_of(link, what, from.as_slice(), None, false)?;
        let Some(end) = target.iter().position(|&byte| byte == 0) else {
            return Ok((target, None));
        };
        target.truncate(end);
        let fault = ReadError::BadLinkTarget {
            tree: node.tree,
            inode: node.inode,
        };
        Ok((target, Some(fault)))
    }

    /// Every name in the filesystem, gathered.
    ///
    /// The root comes first under the empty path, then depth-first with a parent before its
    /// children and siblings in the order their directory stores them.
    ///
    /// # Errors
    ///
    /// As [`walk_with`](Self::walk_with).
    pub fn walk(&mut self) -> Result<Vec<WalkEntry>, ReadError> {
        let mut out = Vec::new();
        self.walk_with::<ReadError, _>(|_, entry| {
            out.push(entry);
            Ok(())
        })?;
        Ok(out)
    }

    /// Walk every name in the filesystem, calling `visit` for each.
    ///
    /// The visitor is handed the reader back, so it can stat, read, and resolve while the walk
    /// is in progress and nothing has to be gathered up front.
    ///
    /// A lenient walk passes over a name that leads to nothing: an inode its tree does not
    /// hold, or a location that is neither an inode nor a subvolume. Every other name of the
    /// tree is still there to be read.
    ///
    /// A lenient walk goes on past a block of a subvolume's tree that does not read, where the
    /// block is below the tree's root. The block's parent records which objects' records the
    /// block held, and the walk keeps them among the deviations it passed. A name whose inode
    /// was in the block is left out, a directory with all that is below it, and a directory
    /// whose names were in it lists those its other blocks hold
    /// ([`read_dir`](Self::read_dir)). A strict walk refuses the tree.
    ///
    /// **Subvolume boundaries are crossed**, so what is walked is the filesystem rather than
    /// one tree. Every bound a walk of an untrusted tree needs — the cycle a crafted image can
    /// describe, the frontier, the depth — is the crate's shared walk rather than this
    /// family's, and what this family supplies is the three things it genuinely decides: what
    /// sits on the frontier, what identifies a directory, and how a directory's names are read.
    ///
    /// # Errors
    ///
    /// Whatever the visitor returns, and a [`ReadError`] converted into it where the filesystem
    /// cannot be walked — including [`ReadError::RepeatedDirectory`] under
    /// [`ReadPolicy::Strict`] where an entry names a directory the tree already reaches, and
    /// [`ReadError::WalkTooLarge`] where the walk reaches the caller's cap.
    pub fn walk_with<E, F>(&mut self, visit: F) -> Result<(), E>
    where
        E: From<ReadError>,
        F: FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    {
        self.walk_within(None, visit)
    }

    /// [`walk_with`](Self::walk_with), over the names whose paths `part` takes in.
    fn walk_within<E, F>(&mut self, part: Option<&TreePart>, mut visit: F) -> Result<(), E>
    where
        E: From<ReadError>,
        F: FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    {
        // The root has no name, so the walk seeds from its children rather than from it.
        // Yielding it first under the empty path is what lets a sink apply the root's own
        // metadata without a second way of asking for it.
        let root = self.root().map_err(E::from)?;
        visit(
            self,
            WalkEntry {
                path: Vec::new(),
                node: root,
            },
        )?;
        crate::walk::drive(self, part, visit)
    }

    /// Walk the whole filesystem and report every deviation, rather than stopping at the first.
    ///
    /// A read stops where it cannot go on. This does not, and it makes two passes.
    ///
    /// **Every tree, block by block.** Each tree the filesystem has is walked, which verifies
    /// the checksum of every block of it, and what cannot be read becomes a finding rather
    /// than an error.
    ///
    /// **Every subvolume's tree, as a tree of files.** The records a read would go through are
    /// held to what a read needs of them and to each other:
    ///
    /// - an inode records one of the seven file types, and a symbolic link a target no longer
    ///   than a path, holding no NUL where the target is in its record as stored;
    /// - a directory's two copies of each entry, the one a lookup finds by name and the one a
    ///   listing reads in order, frame, name the same thing, and are both there, each name
    ///   once and under the hash that is its own;
    /// - an entry's name is one a directory can hold, and what it names is an inode the tree
    ///   holds, of the type the entry records, or a subvolume, which it records as a directory;
    /// - each name an inode records of itself is the name of the entry its directory lists at
    ///   the place the record gives, and that entry names the inode, and an inode records at
    ///   least one or is recorded as being deleted;
    /// - a directory is named by one entry;
    /// - an extended attribute frames;
    /// - an extent record is of a shape and an encoding the format defines, stays inside the
    ///   extent and the item it names, names an address the chunk map covers, and begins
    ///   where the record before it ends or later;
    /// - a file's extent records hold the bytes its inode counts in extents, and cover every run
    ///   of it where the filesystem gives its holes records.
    ///
    /// Three of what it reports are this family's own: **a live log tree**, which means the
    /// committed trees are stale with respect to writes this reader does not replay, reported
    /// in the sentence every family uses for a filesystem left mounted and at the grade a
    /// strict read refuses it at; **a tree block read
    /// through a later copy** because its first failed its checks; and **item types this
    /// reader has no opinion about**, which are skipped, counted, and named.
    ///
    /// What it does *not* do is read file data. [`scan_with_data`](Self::scan_with_data) does,
    /// because it reads every byte of the volume rather than every byte of its metadata — a
    /// different order of cost, and a caller asking whether an image is sound should not pay
    /// it without asking.
    ///
    /// It is of the image as it stands, whatever [`BadRanges`](crate::BadRanges) the reader was
    /// opened with, and says so in
    /// [`bad_ranges_unasked`](crate::ScanReport::bad_ranges_unasked).
    #[must_use]
    pub fn scan(&mut self) -> ScanReport {
        let report = self.over_the_whole(|reader| reader.scan_at(false));
        report.leaving(self.volume.listed())
    }

    /// [`scan`](Self::scan), and then every regular file's bytes held to the checksums the
    /// filesystem recorded for them, as [`verify_data`](Self::verify_data) holds one file's.
    ///
    /// A file is reported at the first sector of it that does not match, or that has no
    /// checksum where the file is checksummed, and the pass goes on to the next file. A file
    /// whose bytes all match is then held to one thing more: every compressed extent of it
    /// expands, since a stream that does not decode can be one its checksum covers.
    #[must_use]
    pub fn scan_with_data(&mut self) -> ScanReport {
        let report = self.over_the_whole(|reader| reader.scan_at(true));
        report.leaving(self.volume.listed())
    }

    /// The two passes of a scan, and the data pass where `data` asks for it.
    fn scan_at(&mut self, data: bool) -> ScanReport {
        let mut scan = Scan::new(self.limits().max_findings);
        let live = self.volume.superblock().generation;
        for (index, &state) in self.volume.mirrors().iter().enumerate() {
            if let Some(anomaly) = mirror_anomaly(index, state, live) {
                scan.found.push(anomaly);
            }
        }
        for anomaly in self.volume.earlier_anomalies() {
            scan.found.push(anomaly);
        }
        // A device longer than its source: the bytes past the source's end are bytes the
        // filesystem counts on and does not have. `btrfs check` 7.1 reports it as an error
        // (observed), and nothing else here does where no copy of the superblock and no tree
        // block falls in the missing part.
        let device = self.volume.superblock().dev_item.total_bytes;
        let held = self.volume.source_bytes();
        if device > held {
            scan.found
                .push(Anomaly::of(&ReadError::ShortSource { device, held }));
        }

        if has_live_log(&self.volume) {
            // The message says what is missing rather than which field held an unexpected
            // value: the filesystem genuinely holds writes the committed trees do not, and
            // every byte this reader hands back is nonetheless the last committed
            // transaction's.
            let log_root = self.volume.superblock().log_root;
            scan.found.push(Anomaly {
                detail: format!(
                    "{}; what is read here is the last committed transaction, without the \
                     writes its log tree holds",
                    crate::finding::NOT_CLEANLY_UNMOUNTED
                ),
                ..Anomaly::of(&ReadError::LiveLogTree { log_root })
            });
        }

        let roots = match self.volume.tree_roots() {
            Ok(roots) => roots,
            Err(e) => {
                let (category, severity) = walk_anomaly(&e);
                scan.at(
                    category,
                    severity,
                    Some(objectid::ROOT_TREE),
                    None,
                    format!("the root tree, which names every other: {e}"),
                );
                return scan.finish();
            }
        };
        for &root in &roots {
            if scan.found.is_full() {
                break;
            }
            // A subvolume being deleted is no subvolume of the filesystem, as a read has it,
            // and its tree is being freed: the part already dropped may be blocks that hold
            // something else by now. It is named and its tree is left unread.
            if self.being_deleted.contains(&root.objectid) {
                scan.at(
                    Category::Tree,
                    Severity::Cosmetic,
                    Some(root.objectid),
                    None,
                    format!(
                        "{} is being deleted; its tree is being freed and was not read",
                        tree_name(root.objectid)
                    ),
                );
                continue;
            }
            // Every item of every tree, so the checksum of every block is verified on the way
            // and every item type met is counted. What the walk *means* is not asked here:
            // this pass is about whether the filesystem describes itself consistently.
            let walked = self.volume.tree(root).for_each_item(|key, _| {
                scan.met_unknown(key.kind);
                !scan.found.is_full()
            });
            if let Err(e) = walked {
                let (category, severity) = walk_anomaly(&e);
                scan.at(
                    category,
                    severity,
                    Some(root.objectid),
                    Some(root.bytenr),
                    format!("{}: {e}", tree_name(root.objectid)),
                );
            }
        }
        self.scan_uuid_mapping(&roots, &mut scan);
        for fault in &self.subvolume_faults {
            scan.found.push(fault.clone());
        }
        for &logical in self.volume.bootstrap_conflicts() {
            scan.found
                .push(Anomaly::of(&ReadError::BootstrapConflict { logical }));
        }
        for (&logical, &owner) in self.volume.owned_by_another() {
            scan.found.push(owner_anomaly(logical, owner));
        }
        for (&logical, through) in self.volume.read_through() {
            scan.found.push(through.anomaly(logical));
        }
        self.scan_filesystem_view(&mut scan, data);
        scan.finish()
    }

    /// The second pass of a scan: each subvolume's tree, read in key order as the files and
    /// directories it holds.
    ///
    /// A tree is read a bounded run of items at a time, so what is held is one run and one
    /// directory's names, whatever the tree's size. A tree that does not walk was reported by
    /// the pass over its blocks, and this pass stops where that one did, with no verdict on the
    /// object it was in: what it had not met of it is in the blocks that do not read.
    fn scan_filesystem_view(&mut self, scan: &mut Scan, data: bool) {
        let trees: Vec<(u64, TreeRoot, u64)> = self
            .subvolumes
            .iter()
            .map(|sub| (sub.id, sub.root, sub.root_dir))
            .collect();
        let mut sound = data.then(Sound::new);
        'trees: for (tree, root, root_dir) in trees {
            let mut view = ViewState::new(tree, root_dir);
            let mut from = DiskKey::MIN;
            let mut done: Option<DiskKey> = None;
            loop {
                if scan.found.is_full() {
                    return;
                }
                let mut batch: Vec<(DiskKey, Vec<u8>)> = Vec::new();
                let mut held = 0usize;
                let walked = self
                    .volume
                    .tree(root)
                    .for_each_item_from(from, |key, item| {
                        if done == Some(*key) {
                            return true;
                        }
                        held += item.len() + VIEW_ITEM_OVERHEAD;
                        batch.push((*key, item.to_vec()));
                        held < VIEW_BATCH
                    });
                if walked.is_err() {
                    continue 'trees;
                }
                let Some(last) = batch.last().map(|(key, _)| *key) else {
                    break;
                };
                for (key, item) in &batch {
                    self.view_item(&mut view, key, item, scan, sound.as_mut());
                }
                if held < VIEW_BATCH {
                    break;
                }
                from = last;
                done = Some(last);
            }
            self.close_object(&mut view, scan, sound.as_mut());
        }
    }

    /// Judge one item of a subvolume's tree as part of the file or directory it belongs to.
    fn view_item(
        &mut self,
        view: &mut ViewState,
        key: &DiskKey,
        data: &[u8],
        scan: &mut Scan,
        sound: Option<&mut Sound>,
    ) {
        // Only an id in the range the format numbers files in is a file's: a tree holds
        // records of its own bookkeeping under ids outside it.
        if !(objectid::FIRST_FREE..=objectid::LAST_FREE).contains(&key.objectid) {
            return;
        }
        if key.objectid != view.inode {
            self.close_object(view, scan, sound);
            view.begin(key.objectid, Coverage::new(&self.volume));
        }
        match key.kind {
            ItemType::INODE_ITEM => match InodeItem::read_from(data) {
                Ok(item) => {
                    let kind = item.mode_type();
                    if entry_type_of(kind).is_none() {
                        view.say(
                            scan,
                            Severity::Structural,
                            format!(
                                "inode {} records file type {kind:#o}, which names no file type",
                                key.objectid
                            ),
                        );
                    } else if kind == MODE_LNK && item.size > MAX_PATH as u64 {
                        view.say(
                            scan,
                            Severity::Structural,
                            format!(
                                "inode {} is a symbolic link whose target is {} bytes, longer \
                                 than any path",
                                key.objectid, item.size
                            ),
                        );
                    }
                    view.item = Some(item);
                }
                Err(e) => view.refused(scan, &e.into()),
            },
            ItemType::DIR_ITEM => {
                let entries = view.framed(scan, data);
                view.has_entries |= !entries.is_empty();
                for (name, location, kind) in entries {
                    if name_hash(&name) != key.offset {
                        view.say(
                            scan,
                            Severity::Integrity,
                            format!(
                                "the entry {} of directory inode {} is keyed by a hash that is \
                                 not its name's, so a lookup of the name does not find it",
                                crate::escape::printable(&name),
                                key.objectid
                            ),
                        );
                    }
                    let repeated = match view.by_name.entry(name) {
                        std::collections::btree_map::Entry::Occupied(held) => {
                            Some(crate::escape::printable(held.key()).to_string())
                        }
                        std::collections::btree_map::Entry::Vacant(free) => {
                            free.insert(NamedEntry {
                                location,
                                kind,
                                listed: false,
                            });
                            None
                        }
                    };
                    if let Some(shown) = repeated {
                        view.say(
                            scan,
                            Severity::Integrity,
                            format!(
                                "directory inode {} holds two entries found by the name {shown}",
                                key.objectid
                            ),
                        );
                    }
                }
            }
            ItemType::DIR_INDEX => {
                let entries = view.framed(scan, data);
                view.has_entries |= !entries.is_empty();
                if entries.len() > 1 {
                    view.say(
                        scan,
                        Severity::Integrity,
                        format!(
                            "{} entries of directory inode {} share position {}",
                            entries.len(),
                            key.objectid,
                            key.offset
                        ),
                    );
                }
                for (name, location, kind) in entries {
                    if crate::path::is_hostile_component(&name) {
                        view.refused(scan, &ReadError::HostileName { name: name.clone() });
                    } else if name.len() > super::MAX_NAME_LEN {
                        view.say(
                            scan,
                            Severity::Structural,
                            format!(
                                "directory inode {} holds a name of {} bytes, longer than the \
                                 {} the format holds",
                                key.objectid,
                                name.len(),
                                super::MAX_NAME_LEN
                            ),
                        );
                    }
                    let copies = |fault| ReadError::EntryCopies {
                        tree: view.tree,
                        directory: key.objectid,
                        name: name.clone(),
                        fault,
                    };
                    let disagreement = match view.by_name.get_mut(&name) {
                        None => Some(copies(LISTED_NOT_FOUND)),
                        Some(named) if named.listed => Some(ReadError::RepeatedName {
                            tree: view.tree,
                            directory: key.objectid,
                            name: name.clone(),
                        }),
                        Some(named) => {
                            named.listed = true;
                            (named.location != location || named.kind != kind)
                                .then(|| copies(NAMES_TWO_THINGS))
                        }
                    };
                    if let Some(err) = disagreement {
                        view.refused(scan, &err);
                    }
                    let entry = Entry {
                        name,
                        location,
                        kind,
                        index: key.offset,
                    };
                    self.view_target(view, key.objectid, &entry, scan);
                }
            }
            ItemType::INODE_REF => {
                view.named = true;
                let mut names = Vec::new();
                let framed = for_each_packed::<InodeRef, _>(data, |head, name| {
                    names.push((key.offset, head.index, name.to_vec()));
                    true
                });
                self.view_names(view, key.objectid, names, framed.is_ok(), scan);
            }
            ItemType::INODE_EXTREF => {
                view.named = true;
                let mut names = Vec::new();
                let framed = for_each_packed::<InodeExtref, _>(data, |head, name| {
                    names.push((head.parent_objectid, head.index, name.to_vec()));
                    true
                });
                self.view_names(view, key.objectid, names, framed.is_ok(), scan);
            }
            ItemType::XATTR_ITEM => {
                if for_each_packed::<DirItem, _>(data, |_, _| true).is_err() {
                    view.refused(
                        scan,
                        &ReadError::BadXattr {
                            tree: view.tree,
                            inode: key.objectid,
                        },
                    );
                }
            }
            ItemType::EXTENT_DATA => match FileExtentItem::read_from(data) {
                Ok(item) => {
                    let at = key.offset;
                    let previous_end = view.coverage.as_ref().map_or(0, |held| held.end);
                    if let Some(fault) = self
                        .extent_fault(&item, data, at, previous_end)
                        .or_else(|| self.written_though_unwritten(&item))
                    {
                        view.refused(
                            scan,
                            &ReadError::BadExtent {
                                tree: view.tree,
                                inode: key.objectid,
                                at,
                                fault,
                            },
                        );
                    }
                    if let Some(link) = view.item
                        && link.mode_type() == MODE_LNK
                        && link.size <= MAX_PATH as u64
                        && at == 0
                        && item.kind.is_inline()
                        && decode::algorithm(item.compression).is_none()
                        && let Ok(stored) = item.inline_data(data)
                    {
                        // A link's target is the bytes of its one record and zeros past them,
                        // up to its size, which a read holds to holding no NUL.
                        let covered = item.ram_bytes.min(link.size);
                        let held = &stored[..stored.len().min(covered as usize)];
                        if held.contains(&0) || (held.len() as u64) < link.size {
                            view.refused(
                                scan,
                                &ReadError::BadLinkTarget {
                                    tree: view.tree,
                                    inode: key.objectid,
                                },
                            );
                        }
                    }
                    if let Some(coverage) = &mut view.coverage {
                        coverage.meet(at, &item);
                    }
                }
                Err(e) => {
                    view.coverage = None;
                    view.refused(scan, &e.into());
                }
            },
            _ => {}
        }
    }

    /// Judge the names inode `inode` records of itself: each `(directory, place, name)` is
    /// held to the entry that directory lists at that place, which names the inode under the
    /// name. `framed` says whether the record they were read from framed whole.
    ///
    /// A directory's entries name what they name, and an inode's records say the same from the
    /// other side, so an entry that has come to name something else leaves the inode it named
    /// recording a name nothing lists: the pinned checker reports it as a reference that does
    /// not resolve (observed). A root directory records itself as its own parent, and has no
    /// entry to be held to.
    fn view_names(
        &mut self,
        view: &ViewState,
        inode: u64,
        names: Vec<(u64, u64, Vec<u8>)>,
        framed: bool,
        scan: &mut Scan,
    ) {
        if !framed {
            view.say(
                scan,
                Severity::Structural,
                format!("the names inode {inode} records of itself do not frame"),
            );
        }
        for (dir, place, name) in names {
            if dir == inode {
                continue;
            }
            // An item that does not read is the pass over every block's to report, and one that
            // does not frame the pass over the directory's own items'.
            let Ok(listed) = self.entries_at(view.tree, dir, place) else {
                continue;
            };
            let names_it = listed.iter().any(|entry| {
                entry.name == name
                    && entry.location.kind == ItemType::INODE_ITEM
                    && entry.location.objectid == inode
            });
            if !names_it {
                view.say(
                    scan,
                    Severity::Integrity,
                    format!(
                        "inode {inode} records the name {} in directory inode {dir} at position \
                         {place}, and the entry the directory lists there does not name it",
                        crate::escape::printable(&name)
                    ),
                );
            }
        }
    }

    /// Judge what one listed entry names: an inode its tree holds, of the type the entry
    /// records, which records the name at the place the entry has and, where it is a directory,
    /// is named by no other entry; or a subvolume.
    fn view_target(&mut self, view: &mut ViewState, dir: u64, entry: &Entry, scan: &mut Scan) {
        let tree = view.tree;
        let (name, location, kind) = (&entry.name[..], entry.location, entry.kind);
        match location.kind {
            ItemType::INODE_ITEM => match self.inode_record(tree, location.objectid) {
                Ok(node) => {
                    if !records_type_of(kind, &node) {
                        view.refused(
                            scan,
                            &ReadError::EntryType {
                                tree,
                                directory: dir,
                                name: name.to_vec(),
                                inode: location.objectid,
                            },
                        );
                    }
                    // Records that do not read are the pass over every block's to report.
                    if self
                        .places_of(tree, dir, entry)
                        .is_ok_and(|places| !places.contains(&entry.index))
                    {
                        view.say(
                            scan,
                            Severity::Integrity,
                            format!(
                                "directory inode {dir} lists {} at position {}, and inode {}, \
                                 which the entry names, does not record that name there",
                                crate::escape::printable(name),
                                entry.index,
                                location.objectid
                            ),
                        );
                    }
                    if node.is_dir() && !view.named_dirs.insert(location.objectid) {
                        view.refused(
                            scan,
                            &ReadError::RepeatedDirectory {
                                tree,
                                inode: location.objectid,
                            },
                        );
                    }
                }
                Err(e) => view.refused(scan, &e),
            },
            // Where a subvolume is linked, or the empty directory an entry naming one is
            // anywhere else: both are directories, and neither is a fault where the entry
            // records one. An entry naming a tree that is not a subvolume's is neither.
            ItemType::ROOT_ITEM if is_subvolume_id(location.objectid) => {
                if !records_directory(kind) {
                    view.refused(
                        scan,
                        &ReadError::EntryType {
                            tree,
                            directory: dir,
                            name: name.to_vec(),
                            inode: location.objectid,
                        },
                    );
                }
            }
            ItemType::ROOT_ITEM => view.refused(
                scan,
                &ReadError::BadDirEntry {
                    tree,
                    inode: dir,
                    fault: NOT_A_SUBVOLUME,
                    kind: location.kind.value(),
                },
            ),
            other => view.refused(
                scan,
                &ReadError::BadDirEntry {
                    tree,
                    inode: dir,
                    fault: "the entry names neither an inode nor a subvolume",
                    kind: other.value(),
                },
            ),
        }
    }

    /// What is wrong with one extent record, as a read of the file would find it, or [`None`].
    ///
    /// The checks a read makes on the way to a record's bytes, made without reading them, and
    /// one a read does not make: that the record begins where the one before it ends or
    /// later, which `previous_end` is.
    fn extent_fault(
        &self,
        item: &FileExtentItem,
        raw: &[u8],
        at: u64,
        previous_end: u64,
    ) -> Option<&'static str> {
        if at < previous_end {
            return Some("the record begins inside the run the record before it covers");
        }
        if item.encryption != 0 || item.other_encoding != 0 {
            return Some(
                "the record names an encryption or an encoding the format has not defined",
            );
        }
        let compressed = match decode::algorithm(item.compression) {
            None => false,
            Some(Some(_)) => true,
            Some(None) => return Some("the record names a compression the format has not defined"),
        };
        if compressed && item.ram_bytes > decode::MAX_UNCOMPRESSED {
            return Some("the record expands to more than this format compresses in");
        }
        if item.kind.is_inline() {
            let stored = item.inline_data(raw).map_or(0, <[u8]>::len) as u64;
            if !compressed && stored < item.ram_bytes {
                return Some("the record claims more bytes than the item holds");
            }
            return at
                .checked_add(item.ram_bytes)
                .is_none()
                .then_some("the record's length runs past the end of the address space");
        }
        if !matches!(item.kind, ExtentKind::Regular | ExtentKind::Prealloc) {
            return Some("the record is of a shape this reader does not define");
        }
        if at.checked_add(item.num_bytes).is_none() {
            return Some("the record's length runs past the end of the address space");
        }
        if item.is_hole() {
            return None;
        }
        let within = if compressed {
            item.ram_bytes
        } else {
            item.disk_num_bytes
        };
        if item
            .offset
            .checked_add(item.num_bytes)
            .is_none_or(|end| end > within)
        {
            return Some("the record's run leaves the extent it names");
        }
        if compressed && item.disk_num_bytes > decode::MAX_COMPRESSED {
            return Some("the extent stores more than this format compresses into");
        }
        if self
            .volume
            .chunk_map()
            .translate(item.disk_bytenr, item.disk_num_bytes)
            .is_err()
        {
            return Some("the extent's address is one the chunk map does not cover");
        }
        None
    }

    /// What is wrong with a record of preallocated space whose bytes have checksums recorded,
    /// or [`None`]: for any other record, and for one whose run has none.
    ///
    /// Space allocated ahead of a write reads as zeros until it is written, and a write over it
    /// leaves a regular record over the sectors written and checksums for them. So a checksum
    /// under a record that says the run was never written is a run that was, and the zeros a
    /// read of it returns are not what the file holds. The pinned checker rejects the pair
    /// (observed).
    fn written_though_unwritten(&mut self, item: &FileExtentItem) -> Option<&'static str> {
        if item.kind != ExtentKind::Prealloc || item.is_hole() {
            return None;
        }
        let from = item.disk_bytenr.checked_add(item.offset)?;
        let to = from.checked_add(item.num_bytes)?;
        // A checksum tree that does not read is a fault of its own, met by the pass over every
        // tree and by the first read of data it covers.
        matches!(self.holds_checksum_within(from, to), Ok(true)).then_some(
            "the record says its run was never written, and checksums are recorded for bytes of it",
        )
    }

    /// Whether the checksum tree records a checksum for any byte of `[from, to)`.
    fn holds_checksum_within(&mut self, from: u64, to: u64) -> Result<bool, ReadError> {
        if self.checksum_run(from)?.is_some() {
            return Ok(true);
        }
        let root = match self.tree_root_of(objectid::CSUM_TREE) {
            Ok(root) => root,
            Err(ReadError::MissingTree { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        let start = DiskKey::new(objectid::EXTENT_CSUM, ItemType::EXTENT_CSUM, from);
        let mut held = false;
        self.volume.tree(root).for_each_item_from(start, |key, _| {
            held = key.objectid == objectid::EXTENT_CSUM
                && key.kind == ItemType::EXTENT_CSUM
                && key.offset < to;
            false
        })?;
        Ok(held)
    }

    /// Finish with the object a pass has been reading: say which names were found and never
    /// listed, what the entries were recorded under, and, where asked, whether a file's bytes
    /// are the bytes its checksums cover and each stream in them one the file can be read from.
    /// `sound` is what that has found so far, where it is asked.
    fn close_object(&mut self, view: &mut ViewState, scan: &mut Scan, sound: Option<&mut Sound>) {
        for (name, named) in &view.by_name {
            if !named.listed {
                view.refused(
                    scan,
                    &ReadError::EntryCopies {
                        tree: view.tree,
                        directory: view.inode,
                        name: name.clone(),
                        fault: FOUND_NOT_LISTED,
                    },
                );
            }
        }
        if view.has_entries {
            let holder = match view.item {
                None => Some("which the tree holds no inode for"),
                Some(item) if item.mode_type() != MODE_DIR => Some("which is not a directory"),
                Some(_) => None,
            };
            if let Some(holder) = holder {
                view.say(
                    scan,
                    Severity::Structural,
                    format!("entries are recorded under inode {}, {holder}", view.inode),
                );
            }
        }
        if let Some(item) = view.item
            && Coverage::judges(&item)
            && let Some(coverage) = view.coverage.take()
        {
            for fault in coverage.faults(&item) {
                view.refused(scan, &fault.of(view.tree, view.inode));
            }
        }
        if let Some(item) = view.item
            && !view.named
            && view.inode != view.root_dir
            && !self.being_removed(view.tree, view.inode)
        {
            view.say(
                scan,
                Severity::Integrity,
                format!(
                    "inode {}, of {} bytes, records no name of itself, and nothing records it \
                     as being deleted",
                    view.inode, item.size
                ),
            );
        }
        if let Some(sound) = sound
            && let Some(item) = view.item
            && item.mode_type() == MODE_REG
        {
            let node = Node {
                tree: view.tree,
                inode: view.inode,
                item,
                stub: false,
            };
            match self.verify_and_expand(&node, sound) {
                Ok(()) => {}
                Err(
                    e @ (ReadError::DataChecksum { .. } | ReadError::MissingDataChecksum { .. }),
                ) => {
                    scan.found.push(data_anomaly(&node, &e));
                }
                Err(e) => view.refused(scan, &e),
            }
        }
        view.by_name.clear();
        view.has_entries = false;
        view.item = None;
    }

    /// Whether subvolume `tree` records inode `inode` as one being deleted: a file its last name
    /// is gone from, which something held open or a crash left to be freed. One whose record
    /// does not read is taken to be, since that is a fault of its own.
    fn being_removed(&mut self, tree: u64, inode: u64) -> bool {
        let Ok(root) = self.tree_root(tree) else {
            return true;
        };
        let key = DiskKey::new(objectid::ORPHAN, ItemType::ORPHAN_ITEM, inode);
        !matches!(self.volume.tree(root).find_exact(key), Ok(None))
    }

    /// Hold the UUID tree and the subvolume root items to each other.
    ///
    /// Each names the other: a subvolume's root item records its identifier, and the UUID tree
    /// maps that identifier back to the subvolume. The pair can disagree while every block and
    /// every item of both trees verifies, so the agreement is a check of its own rather than a
    /// property a walk implies. An all-zero identifier records that none was set, and has no
    /// entry to be held to.
    ///
    /// The tree is an index of what the root items say, which the format's own tooling rebuilds
    /// on the next writable mount, and the pinned checker accepts one with an entry missing
    /// (observed): a missing entry is a lookup that finds nothing, and an entry that
    /// contradicts a root item one that finds the wrong thing. The superblock's
    /// `uuid_tree_generation` is the transaction the tree was last kept current in, and one
    /// behind the live transaction says the tree is not (documented), so there the mapping is
    /// held to nothing. Zero records no transaction, which is what `mkfs.btrfs` writes beside a
    /// tree it filled (observed).
    fn scan_uuid_mapping(&mut self, roots: &[TreeRoot], scan: &mut Scan) {
        let Some(&uuid_root) = roots
            .iter()
            .find(|root| root.objectid == objectid::UUID_TREE)
        else {
            return;
        };
        let sb = self.volume.superblock();
        let kept = sb.uuid_tree_generation;
        let current = kept == 0 || kept == sb.generation;
        // What the root items record, keyed by subvolume id. Gathered when the filesystem was
        // opened, so this reads it rather than walking the root tree again.
        let recorded: std::collections::HashMap<u64, [u8; 16]> = self
            .subvolumes
            .iter()
            .map(|sub| (sub.id, sub.uuid))
            .collect();
        let mut satisfied: HashSet<u64> = HashSet::new();
        let (unidentified, being_deleted) = (&self.unidentified, &self.being_deleted);
        let walked = self.volume.tree(uuid_root).for_each_item(|key, data| {
            if key.kind != ItemType::UUID_SUBVOL {
                return true;
            }
            // The key is the identifier split in half; the data is the subvolume ids it maps
            // to, 8 bytes each.
            let mut uuid = [0u8; 16];
            uuid[..8].copy_from_slice(&key.objectid.to_le_bytes());
            uuid[8..].copy_from_slice(&key.offset.to_le_bytes());
            if data.is_empty() || data.len() % 8 != 0 {
                scan.at(
                    Category::Item,
                    Severity::Structural,
                    Some(objectid::UUID_TREE),
                    None,
                    format!(
                        "the UUID tree's entry for {} holds {} bytes, which is not a list of \
                         8-byte subvolume ids",
                        crate::escape::hex(&uuid),
                        data.len()
                    ),
                );
                return !scan.found.is_full();
            }
            if !current {
                return true;
            }
            for id in data.as_chunks::<8>().0 {
                let id = u64::from_le_bytes(*id);
                // A subvolume whose root item records no identifier of its own has none to
                // disagree with the tree, and one being deleted keeps its entry until its
                // tree is gone.
                if unidentified.contains(&id) || being_deleted.contains(&id) {
                    continue;
                }
                match recorded.get(&id) {
                    Some(held) if *held == uuid => {
                        satisfied.insert(id);
                    }
                    Some(_) => scan.at(
                        Category::Item,
                        Severity::Integrity,
                        Some(objectid::UUID_TREE),
                        None,
                        format!(
                            "the UUID tree maps identifier {} to subvolume {id}, whose root \
                             item records a different identifier",
                            crate::escape::hex(&uuid)
                        ),
                    ),
                    None => scan.at(
                        Category::Item,
                        Severity::Integrity,
                        Some(objectid::UUID_TREE),
                        None,
                        format!(
                            "the UUID tree maps identifier {} to subvolume {id}, which does \
                             not exist",
                            crate::escape::hex(&uuid)
                        ),
                    ),
                }
            }
            !scan.found.is_full()
        });
        if walked.is_err() || !current {
            // The walk of a tree that does not walk was reported by the pass above, and the
            // mapping cannot be judged on one.
            return;
        }
        for sub in &self.subvolumes {
            if scan.found.is_full() {
                break;
            }
            if sub.uuid != [0; 16] && !satisfied.contains(&sub.id) {
                scan.at(
                    Category::Item,
                    Severity::Conformance,
                    Some(objectid::UUID_TREE),
                    None,
                    format!(
                        "subvolume {} records identifier {} and the UUID tree has no entry \
                         mapping it back",
                        sub.id,
                        crate::escape::hex(&sub.uuid)
                    ),
                );
            }
        }
    }

    /// Hold every byte of a regular file against the checksums the filesystem recorded for it.
    ///
    /// **The check no other family in this crate can make.** ext4 checksums its metadata and
    /// not its data; neither FAT nor exFAT checksums anything. btrfs keeps a checksum per
    /// sector of every data extent in a tree of its own, in the algorithm its superblock names,
    /// so an extent that has decayed on the medium, or a file whose bytes were replaced under a correct-looking tree, is detectable — and a
    /// reader that verified only what it walked through would not detect either.
    ///
    /// Where a data chunk is mirrored, the bytes held are the first copy's, which is the copy a
    /// strict read hands out.
    ///
    /// What is verified is the bytes **on the volume**, which is what the checksums cover. A
    /// compressed extent is therefore verifiable without being decompressed, and this verifies
    /// one.
    ///
    /// Three kinds of run are skipped, and each for a reason the format states: a hole and a
    /// preallocated extent hold nothing to check, and a file whose inode carries
    /// [`NODATASUM`](super::ondisk::InodeFlags::NODATASUM) has no checksums recorded at all.
    ///
    /// # Errors
    ///
    /// [`ReadError::DataChecksum`] naming the address whose bytes do not match,
    /// [`ReadError::MissingDataChecksum`] where a file that should have one has none, and
    /// whatever reading the trees or the data refuses.
    pub fn verify_data(&mut self, node: &Node) -> Result<(), ReadError> {
        self.over_the_whole(|reader| reader.verify_as_it_stands(node))
    }

    /// [`verify_data`](Self::verify_data), once no copy is chosen by the listed ranges.
    fn verify_as_it_stands(&mut self, node: &Node) -> Result<(), ReadError> {
        if !checksummed(node) || (!node.is_file() && !node.is_symlink()) {
            return Ok(());
        }
        let (mut buf, mut sound) = (Vec::new(), Sound::new());
        for record in self.extent_records(node, 0, u64::MAX)? {
            if let Some(run) = self.verified_run(node, &record)? {
                self.verify_run(node, run, &mut buf, &mut sound)?;
            }
        }
        Ok(())
    }

    /// Verify a regular file as [`verify_data`](Self::verify_data) does, and expand each of its
    /// compressed extents as a read of the file would, passing over what `sound` holds and
    /// adding to it.
    ///
    /// A stream is covered by a checksum as any other bytes are, and a stream that does not
    /// decode can be one its checksum covers perfectly. Expanding each is what a scan asked to
    /// read data adds to holding the bytes to their checksums: whether what they are a stream of
    /// is the file.
    ///
    /// A checksum that fails is what is wrong with the file wherever it is, so a stream that
    /// fails ahead of it is said only where every checksum holds.
    fn verify_and_expand(&mut self, node: &Node, sound: &mut Sound) -> Result<(), ReadError> {
        let mut buf = Vec::new();
        let mut expanded = Ok(());
        for record in self.extent_records(node, 0, u64::MAX)? {
            let ExtentRecord { at, ref item, .. } = record;
            let algorithm = decode::algorithm(item.compression)
                .flatten()
                .filter(|algorithm| algorithm.available())
                .filter(|_| !item.is_hole() && item.kind != ExtentKind::Prealloc);
            // The stream this record leads to, where it is to be expanded and lies in an extent.
            let stream = (item.kind == ExtentKind::Regular
                && item.disk_num_bytes <= decode::MAX_COMPRESSED
                && !sound.expands(item))
            .then_some(algorithm)
            .flatten();
            // Whether `buf` holds the stream, which is one read for both questions.
            let mut held = false;
            if checksummed(node)
                && let Some(run) = self.verified_run(node, &record)?
            {
                if stream.is_some() {
                    held = self.verify_whole(node, run, &mut buf, sound)?;
                } else {
                    self.verify_run(node, run, &mut buf, sound)?;
                }
            }
            if expanded.is_err() {
                continue;
            }
            expanded = match (stream, algorithm) {
                (Some(algorithm), _) => {
                    let read = if held {
                        Ok(())
                    } else {
                        buf.resize(item.disk_num_bytes as usize, 0);
                        self.volume.read_at(item.disk_bytenr, &mut buf)
                    };
                    read.and_then(|()| self.expand_stream(node, &record, algorithm, &buf, sound))
                }
                (None, Some(algorithm)) if item.kind.is_inline() => item
                    .inline_data(&record.raw)
                    .map_err(ReadError::from)
                    .and_then(|stored| self.expand(node, at, item, algorithm, stored))
                    .and_then(|whole| hold_expansion(node, at, item, whole.produced)),
                _ => Ok(()),
            };
        }
        expanded
    }

    /// Expand `stored`, the stream of the regular extent `record` leads to, and add it to
    /// `sound` where it produces all the record declares.
    fn expand_stream(
        &mut self,
        node: &Node,
        record: &ExtentRecord,
        algorithm: Algorithm,
        stored: &[u8],
        sound: &mut Sound,
    ) -> Result<(), ReadError> {
        let ExtentRecord { at, ref item, .. } = *record;
        let whole = self.expand(node, at, item, algorithm, stored)?;
        hold_expansion(node, at, item, whole.produced)?;
        // One that stops short holds for this file, and may not for another.
        if whole.produced as u64 == item.ram_bytes {
            sound.add_stream(item);
        }
        Ok(())
    }

    /// The run of the volume that `record`'s bytes are read from, whole sectors of it, or
    /// [`None`] where the record leads to nothing that has a checksum.
    fn verified_run(
        &self,
        node: &Node,
        record: &ExtentRecord,
    ) -> Result<Option<std::ops::Range<u64>>, ReadError> {
        let ExtentRecord { at, ref item, .. } = *record;
        if item.kind.is_inline() || item.is_hole() || item.kind == ExtentKind::Prealloc {
            return Ok(None);
        }
        let bad = |fault| ReadError::BadExtent {
            tree: node.tree,
            inode: node.inode,
            at,
            fault,
        };
        if item.kind != ExtentKind::Regular {
            return Err(bad("the record is of a shape this reader does not define"));
        }
        // The sectors this record's bytes are read from. A compressed extent is one stream,
        // so every byte a record reads depends on the whole of it, and the whole extent is
        // checked. An uncompressed record reads its own share, from its offset for its
        // length, and that share is what holds checksums: a write into part of a
        // preallocated extent leaves a regular record over the written sectors, which
        // carry checksums, and preallocated records over the rest, which do not.
        let past = || bad("the extent's address runs past the end of the address space");
        let sector = u64::from(self.volume.superblock().sectorsize);
        let (from, len) = if item.compression == super::ondisk::Compression::None {
            let first = item.offset - item.offset % sector;
            let last = item
                .offset
                .checked_add(item.num_bytes)
                .and_then(|end| end.checked_next_multiple_of(sector))
                .ok_or_else(past)?
                .min(item.disk_num_bytes.max(first));
            (first, last - first)
        } else {
            (0, item.disk_num_bytes)
        };
        let from = item.disk_bytenr.checked_add(from).ok_or_else(past)?;
        let to = from.checked_add(len).ok_or_else(past)?;
        Ok(Some(from..to))
    }

    /// Hold the bytes of `run` to the checksum tree for the file `node`, but for the sectors
    /// `sound` holds, and add those that hold to it.
    ///
    /// They are read a window at a time, so a run of any length goes through a `buf` of one
    /// size, which grows to the longest it is asked for and serves every run of a file.
    fn verify_run(
        &mut self,
        node: &Node,
        run: std::ops::Range<u64>,
        buf: &mut Vec<u8>,
        sound: &mut Sound,
    ) -> Result<(), ReadError> {
        let sector = u64::from(self.volume.superblock().sectorsize);
        let window = (VERIFY_WINDOW as u64).next_multiple_of(sector);
        let mut logical = run.start;
        while logical < run.end {
            let unread = sound.first_unheld(logical..run.end, sector);
            let to = sound.first_held(unread..run.end, sector, window);
            if unread < to {
                buf.resize((to - unread) as usize, 0);
                self.volume.read_at(unread, buf)?;
                self.hold_to_checksums(node, unread, buf, sound)?;
            }
            logical = to;
        }
        Ok(())
    }

    /// Fill `buf` with the whole of `run`, which is short, and hold it to the checksum tree as
    /// [`verify_run`](Self::verify_run) does. Answers whether it was read: a run of nothing is
    /// not.
    fn verify_whole(
        &mut self,
        node: &Node,
        run: std::ops::Range<u64>,
        buf: &mut Vec<u8>,
        sound: &mut Sound,
    ) -> Result<bool, ReadError> {
        if run.is_empty() {
            return Ok(false);
        }
        let sector = u64::from(self.volume.superblock().sectorsize);
        buf.resize((run.end - run.start) as usize, 0);
        self.volume.read_at(run.start, buf)?;
        if sound.first_unheld(run.clone(), sector) < run.end {
            self.hold_to_checksums(node, run.start, buf, sound)?;
        }
        Ok(true)
    }

    /// Hold `bytes`, read from `logical`, to the checksum tree, and add their sectors to `sound`
    /// where each holds and finding that out met nothing wrong on the way.
    fn hold_to_checksums(
        &mut self,
        node: &Node,
        logical: u64,
        bytes: &[u8],
        sound: &mut Sound,
    ) -> Result<(), ReadError> {
        let met = self.volume.passed_deviations().met();
        match self.unvouched(node, logical, bytes, 1)?.pop() {
            Some((_, Recorded::Unread(e))) => return Err(e),
            Some((first, _)) => return Err(first.refusal()),
            None => {}
        }
        if self.volume.passed_deviations().met() == met {
            let sector = u64::from(self.volume.superblock().sectorsize);
            sound.add(logical..logical + bytes.len() as u64, sector);
        }
        Ok(())
    }

    /// The sectors of `bytes`, read from `logical`, that the checksum tree does not vouch for:
    /// at most `most` of them, in address order, each with what the tree has for it.
    ///
    /// `bytes` begins on a sector boundary. One descent of the checksum tree serves every
    /// sector the record it finds covers, so a run of data costs a descent per checksum record
    /// and a digest per sector. Where a descent does not read, only its own sector goes without
    /// a record: the next may be found by other blocks of the tree.
    ///
    /// # Errors
    ///
    /// A source that fails, and a record in listed bytes under a policy that refuses it.
    fn unvouched(
        &mut self,
        node: &Node,
        logical: u64,
        bytes: &[u8],
        most: usize,
    ) -> Result<Vec<(UnverifiedData, Recorded)>, ReadError> {
        let sector = self.volume.superblock().sectorsize as usize;
        let checksum = self.volume.checksum_type();
        let digest = checksum.digest_len();
        // Where they are taken on several threads, the digests of every sector, taken before the
        // first is held to its record.
        let threads = self.volume.threads();
        let ahead = (threads != Threads::ONE && checksum.is_slow()).then(|| {
            let mut ahead = vec![0; bytes.len().div_ceil(sector) * digest];
            checksum.digests(bytes, sector, &mut ahead, threads);
            ahead
        });
        let holds = |at: usize, recorded: &ChecksumField| match &ahead {
            Some(ahead) => ahead[at / sector * digest..][..digest] == recorded[..digest],
            None => checksum.field(&bytes[at..bytes.len().min(at + sector)]) == *recorded,
        };
        let mut found = Vec::new();
        let mut run: Option<ChecksumRun> = None;
        let mut at = 0usize;
        while at < bytes.len() && found.len() < most {
            let address = logical + at as u64;
            let take = sector.min(bytes.len() - at);
            if run
                .as_ref()
                .is_none_or(|run| address < run.from || address >= run.to)
            {
                self.hold_digests(run.take())?;
                run = match self.checksum_run(address) {
                    Ok(run) => run,
                    Err(e) if Anomaly::of(&e).is_source_failure() => return Err(e),
                    Err(e) => {
                        let sector = UnverifiedData {
                            tree: node.tree,
                            inode: node.inode,
                            logical: address,
                            mismatch: false,
                        };
                        found.push((sector, Recorded::Unread(e)));
                        at += take;
                        continue;
                    }
                };
            }
            let recorded = run.as_mut().and_then(|run| {
                let index = ((address - run.from) / sector as u64) as usize * digest;
                let mut field: ChecksumField = [0; CSUM_FIELD_LEN];
                field[..digest].copy_from_slice(run.digests.get(index..index + digest)?);
                let first = run.used.as_ref().map_or(index, |used| used.start);
                run.used = Some(first..index + digest);
                Some(field)
            });
            if recorded.is_none_or(|recorded| !holds(at, &recorded)) {
                let sector = UnverifiedData {
                    tree: node.tree,
                    inode: node.inode,
                    logical: address,
                    mismatch: recorded.is_some(),
                };
                found.push((sector, recorded.map_or(Recorded::Nothing, Recorded::Field)));
            }
            at += take;
        }
        self.hold_digests(run)?;
        Ok(found)
    }

    /// Hold the digests that a read took from `run` to the listed ranges. What the bytes of a
    /// file were held to is then no more the medium's own than they would be.
    fn hold_digests(&mut self, run: Option<ChecksumRun>) -> Result<(), ReadError> {
        let Some((run, used)) = run.and_then(|mut run| run.used.take().map(|used| (run, used)))
        else {
            return Ok(());
        };
        let met = self
            .volume
            .listed_in(run.place.at + used.start as u64, used.len());
        let (tree, what) = (objectid::CSUM_TREE, "the record of a file's checksums");
        self.volume
            .hold_tree_record(tree, Some(run.place.block), what, &met)
    }

    /// Fill `buf` with the bytes at `logical` for a read of `node`, held to the checksum tree as
    /// the policy in force disposes.
    ///
    /// `logical` is where a sector begins. A strict read takes the first copy and stops at the
    /// first sector of it that is not vouched for. A lenient one goes on: where the chunk is
    /// mirrored, a sector whose first copy fails its checksum, or that the source ends before,
    /// is taken from the first later copy that holds, and a sector no copy vouches for is
    /// handed out as the first has it and kept in [`unverified_data`](Self::unverified_data).
    /// The copies are the chunk's, translated once for the run: at most as many as its profile
    /// keeps, which is four.
    ///
    /// Under either policy, a sector of the first copy that lies in a range the reader was told
    /// is bad is taken from a later copy that lies in none and that the checksum tree does not
    /// fault, where there is one. What of the run comes from a listed range all the same is held
    /// to the policy as `given` says it reaches the file.
    fn read_held(
        &mut self,
        node: &Node,
        logical: u64,
        buf: &mut [u8],
        given: &Given,
    ) -> Result<(), ReadError> {
        let checksummed = checksummed(node);
        let places = self
            .volume
            .chunk_map()
            .copies_of(logical, buf.len() as u64)?;
        let strict = self.policy() == ReadPolicy::Strict;
        let taken = if strict {
            self.volume.read_placed(logical, places[0], buf)?;
            0
        } else {
            self.read_first_copy_there(node, logical, &places, buf)?
        };
        let mut from = Sectors {
            places,
            taken,
            elsewhere: BTreeMap::new(),
        };
        self.take_unlisted(node, logical, buf, checksummed, &mut from)?;
        if strict {
            if checksummed {
                match self.unvouched(node, logical, buf, 1)?.pop() {
                    Some((_, Recorded::Unread(e))) => return Err(e),
                    Some((fault, _)) => return Err(fault.refusal()),
                    None => {}
                }
            }
        } else if checksummed {
            self.hold_sectors(node, logical, buf, &mut from)?;
        }
        self.hold_given(&from, buf.len(), given)
    }

    /// Hold the sectors of `buf`, which a lenient read of `node` took from `logical` on, to the
    /// checksum tree, taking each that fails from the first copy that holds.
    fn hold_sectors(
        &mut self,
        node: &Node,
        logical: u64,
        buf: &mut [u8],
        from: &mut Sectors,
    ) -> Result<(), ReadError> {
        let sector = self.volume.superblock().sectorsize as usize;
        let mut other = Vec::new();
        for (fault, recorded) in self.unvouched(node, logical, buf, usize::MAX)? {
            let at = (fault.logical - logical) as usize;
            let bytes = at..buf.len().min(at + sector);
            if let Recorded::Field(recorded) = &recorded
                && from.places.len() > 1
            {
                other.resize(bytes.len(), 0);
                let copy =
                    self.vouched_copy(&fault, &from.places, at, from.taken, recorded, &mut other)?;
                if let Some(copy) = copy {
                    from.elsewhere.insert(at, (bytes.len(), copy));
                    buf[bytes].copy_from_slice(&other);
                    self.say_read_through(node, fault.logical, copy, &fault.refusal());
                    continue;
                }
            }
            match recorded {
                Recorded::Field(_) => self.say_of_data(node, DataFault::Mismatch, || {
                    data_anomaly(node, &fault.refusal())
                }),
                Recorded::Nothing => self.say_of_data(node, DataFault::Unrecorded, || {
                    data_anomaly(node, &fault.refusal())
                }),
                Recorded::Unread(e) => self.say_of_data(node, DataFault::Unread, || Anomaly {
                    category: Category::Data,
                    severity: Severity::Integrity,
                    tree: Some(node.tree),
                    logical: Some(fault.logical),
                    detail: format!(
                        "{}: inode {}: the record of the checksum of the data at {} does not \
                         read ({e}), so nothing says whether that data is as it was written",
                        tree_name(node.tree),
                        node.inode,
                        fault.logical
                    ),
                }),
            }
            if self.unverified.len() < self.limits().max_findings {
                self.unverified.insert(fault.logical, fault);
            }
        }
        Ok(())
    }

    /// Take each sector of `buf`, read from `logical` on, that lies in a listed range from a
    /// later copy that lies in none, where one reads and the checksum tree does not fault it.
    fn take_unlisted(
        &mut self,
        node: &Node,
        logical: u64,
        buf: &mut [u8],
        checksummed: bool,
        from: &mut Sectors,
    ) -> Result<(), ReadError> {
        if self.volume.listed().is_empty() || from.places.len() < 2 {
            return Ok(());
        }
        let sector = self.volume.superblock().sectorsize as usize;
        let place = from.places[from.taken];
        let met: Vec<_> = self
            .volume
            .listed()
            .within(place, buf.len() as u64)
            .map(|range| {
                let part = self.volume.listed().in_file(&range, place, 0);
                (range, part.offset, part.offset + part.length)
            })
            .collect();
        let sectors: BTreeSet<usize> = met
            .iter()
            .flat_map(|&(_, start, end)| {
                (start as usize / sector..=(end - 1) as usize / sector).map(|n| n * sector)
            })
            .collect();
        let mut other = Vec::new();
        for at in sectors {
            let bytes = at..buf.len().min(at + sector);
            other.resize(bytes.len(), 0);
            for copy in (0..from.places.len()).filter(|&copy| copy != from.taken) {
                let there = from.places[copy] + at as u64;
                if self
                    .volume
                    .listed()
                    .within(there, bytes.len() as u64)
                    .next()
                    .is_some()
                {
                    continue;
                }
                let logical = logical + at as u64;
                match self.volume.read_placed(logical, there, &mut other) {
                    Ok(()) => {}
                    Err(ReadError::SourceEnds { .. }) => continue,
                    Err(e) => return Err(e),
                }
                // One the tree records no checksum for is no worse here than in the first copy.
                if checksummed
                    && self
                        .unvouched(node, logical, &other, 1)?
                        .first()
                        .is_some_and(|(fault, _)| fault.mismatch)
                {
                    continue;
                }
                buf[bytes.clone()].copy_from_slice(&other);
                from.elsewhere.insert(at, (bytes.len(), copy));
                for (range, start, end) in &met {
                    let lo = (*start).max(bytes.start as u64);
                    let hi = (*end).min(bytes.end as u64);
                    if lo < hi {
                        let mut spared = range.clone();
                        spared.offset += lo - start;
                        spared.length = hi - lo;
                        self.volume.passed_deviations_mut().spare(&spared);
                    }
                }
                break;
            }
        }
        Ok(())
    }

    /// Hold what a file is given of a run of `len` bytes, whose sectors came from where `from`
    /// says, to the listed ranges.
    fn hold_given(&mut self, from: &Sectors, len: usize, given: &Given) -> Result<(), ReadError> {
        if self.volume.listed().is_empty() {
            return Ok(());
        }
        let mut met = Vec::new();
        for (at, len, physical) in from.runs(len) {
            match given {
                Given::Stored { within, place } => {
                    let lo = at.max(within.start);
                    let hi = (at + len).min(within.end);
                    if lo < hi {
                        self.volume.hold_content(
                            physical + (lo - at) as u64,
                            (hi - lo) as u64,
                            place + (lo - within.start) as u64,
                        )?;
                    }
                }
                Given::Expanded { .. } => {
                    met.extend(self.volume.listed().within(physical, len as u64));
                }
            }
        }
        match *given {
            Given::Expanded { place, len } => self.volume.hold_made(CONTENT, met, place, len),
            Given::Stored { .. } => Ok(()),
        }
    }

    /// Fill `buf` from the first of the run's copies, which begin at `places`, that the source
    /// reaches the end of, returning which that was.
    fn read_first_copy_there(
        &mut self,
        node: &Node,
        logical: u64,
        places: &[u64],
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        let mut first = None;
        for (copy, &place) in places.iter().enumerate() {
            match self.volume.read_placed(logical, place, buf) {
                Ok(()) => {
                    if let Some(fault) = first {
                        self.say_read_through(node, logical, copy, &fault);
                    }
                    return Ok(copy);
                }
                Err(fault @ ReadError::SourceEnds { .. }) => {
                    first.get_or_insert(fault);
                }
                Err(fault) => return Err(fault),
            }
        }
        Err(first.expect("a chunk has at least one copy, and the source ends before each"))
    }

    /// The first of the run's copies but `taken` whose sector `fault`, `at` bytes into the run,
    /// holds the checksum field `recorded`, with the sector's bytes in `buf`. The run's copies
    /// begin at `places`.
    fn vouched_copy(
        &mut self,
        fault: &UnverifiedData,
        places: &[u64],
        at: usize,
        taken: usize,
        recorded: &ChecksumField,
        buf: &mut [u8],
    ) -> Result<Option<usize>, ReadError> {
        let checksum = self.volume.checksum_type();
        for (copy, &place) in places.iter().enumerate().filter(|&(copy, _)| copy != taken) {
            // Inside the device: the chunk map holds every copy of the run to it.
            match self
                .volume
                .read_placed(fault.logical, place + at as u64, buf)
            {
                Ok(()) if checksum.field(buf) == *recorded => return Ok(Some(copy)),
                Ok(()) | Err(ReadError::SourceEnds { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// Say that a read of `node` took the data at `logical` from copy `copy`, the first having
    /// failed as `fault` says.
    fn say_read_through(&mut self, node: &Node, logical: u64, copy: usize, fault: &ReadError) {
        self.say_of_data(node, DataFault::ReadThrough, || Anomaly {
            category: Category::Data,
            severity: Severity::Integrity,
            tree: Some(node.tree),
            logical: Some(logical),
            detail: format!(
                "{}: inode {}: {fault}, and it was read through copy {copy}",
                tree_name(node.tree),
                node.inode
            ),
        });
    }

    /// Keep what `anomaly` says among the deviations this reader passed, every time a read of
    /// `node` goes on past `what`, in the words of the first sector of the file it was met at:
    /// the account holds one deviation of the kind for the file and counts each meeting, and
    /// the sectors are [`unverified_data`](Self::unverified_data)'s to name.
    fn say_of_data(&mut self, node: &Node, what: DataFault, anomaly: impl FnOnce() -> Anomaly) {
        let said = self
            .data_said
            .entry((node.tree, node.inode, what))
            .or_insert_with(anomaly);
        self.volume.note(said);
    }

    /// The checksum record covering `logical`. [`None`] where the checksum tree has no record
    /// covering the address, or the filesystem has no checksum tree.
    ///
    /// An `EXTENT_CSUM` item is keyed by the logical address its first checksum covers and
    /// holds one digest per sector from there, so the record covering an address is the last
    /// item keyed at or before it — and whether it reaches that far is arithmetic on its own
    /// length.
    fn checksum_run(&mut self, logical: u64) -> Result<Option<ChecksumRun>, ReadError> {
        let sector = u64::from(self.volume.superblock().sectorsize);
        let digest = self.volume.checksum_type().digest_len();
        let root = match self.tree_root_of(objectid::CSUM_TREE) {
            Ok(root) => root,
            Err(ReadError::MissingTree { .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let wanted = DiskKey::new(objectid::EXTENT_CSUM, ItemType::EXTENT_CSUM, logical);
        let found = self.volume.tree(root).find_placed_at_or_before(wanted)?;
        let Some((found, place)) = found else {
            return Ok(None);
        };
        if found.key.objectid != objectid::EXTENT_CSUM || found.key.kind != ItemType::EXTENT_CSUM {
            return Ok(None);
        }
        let covered = (found.data.len() / digest) as u64 * sector;
        // Checked, because the offset is a key the image supplies: an item keyed near the
        // top of the address space would wrap the sum, and a wrapped bound answers "covered"
        // for addresses the record never reached.
        let Some(end) = found.key.offset.checked_add(covered) else {
            return Ok(None);
        };
        if logical >= end {
            return Ok(None);
        }
        Ok(Some(ChecksumRun {
            from: found.key.offset,
            to: end,
            digests: found.data,
            place,
            used: None,
        }))
    }

    /// Where one of the filesystem's own trees begins, found through the root tree.
    ///
    /// Separate from [`tree_root`](Self::tree_root), which answers for a subvolume: a subvolume
    /// is gathered at open because a walk crosses into one, and the filesystem's own trees are
    /// reached rarely and looked up when they are.
    fn tree_root_of(&mut self, objectid: u64) -> Result<TreeRoot, ReadError> {
        let root_tree = self.volume.root_tree();
        let key = DiskKey::new(objectid, ItemType::ROOT_ITEM, 0);
        let found = self.volume.tree(root_tree).find_placed(key)?;
        let (found, place) = found
            .filter(|(found, _)| {
                found.key.objectid == objectid && found.key.kind == ItemType::ROOT_ITEM
            })
            .ok_or(ReadError::MissingTree { objectid })?;
        let met = self.volume.listed_in(place.at, found.data.len());
        self.volume
            .hold_tree_record(root_tree.objectid, Some(place.block), A_RECORD, &met)?;
        let item = RootItem::read_from(&found.data)
            .map_err(|source| ReadError::BadRootItem { objectid, source })?;
        Ok(TreeRoot {
            objectid,
            bytenr: item.bytenr,
            level: item.level,
            generation: item.generation,
        })
    }

    /// The names below `dir`, as frontier elements under `path`, in reverse order so a stack
    /// pops them in the order the directory stores them.
    ///
    /// A name no directory can hold stops the walk here rather than becoming a path: a name
    /// carrying a separator would traverse out of its own directory in every path built from
    /// it, which is what an extraction would then write.
    fn pending_children(
        &mut self,
        dir: &Node,
        path: &Rc<[u8]>,
    ) -> Result<Vec<crate::walk::Unjoined<Pending>>, ReadError> {
        let entries = self
            .read_dir_at(dir, Some(path))?
            .into_iter()
            .map(|e| (e.name, (*dir, e.kind, e.location)));
        crate::walk::frontier(
            path,
            entries,
            |name| ReadError::HostileName { name },
            |path| ReadError::PathTooLong { path },
        )
    }

    /// The node the entry `name` of directory `dir` names by `location`.
    ///
    /// An entry naming a subvolume crosses into it where the subvolume's backref names this
    /// directory of this tree under this name, which is the one place the subvolume is linked.
    /// Any other entry naming it is a [stub](Node::stub), an empty directory, and is not
    /// crossed: a snapshot of a subvolume holding nested ones keeps their entries, and
    /// following them would read the nested subvolumes as the snapshot's content. An entry
    /// naming a subvolume the filesystem holds no tree for is the same stub, since nothing
    /// links that subvolume here either: it is what the snapshot's entry is once the nested
    /// subvolume has been deleted. Either way what it names is a directory, and an entry
    /// recording another type is held to the policy as one disagreeing with its inode is.
    ///
    /// A lenient read departs from that in two places the open has already named: a subvolume
    /// no entry is linked to by its own record is crossed into from any entry naming it, since
    /// its files are there and no other path reaches them, and one whose tree holds no root
    /// directory is the empty directory.
    ///
    /// `at` names the entry as far as the caller knows it, its path or its name, for a node that
    /// is no kind of file: no reader above this one can write it, so what a lenient read keeps
    /// of it says where it was.
    fn at_location(
        &mut self,
        dir: &Node,
        name: &[u8],
        kind: DirEntryType,
        location: DiskKey,
        at: &[u8],
    ) -> Result<Node, ReadError> {
        let tree = dir.tree;
        match location.kind {
            ItemType::INODE_ITEM => {
                let node = self.inode_reached(tree, location.objectid, Some(at))?;
                if let Some(fault) = typeless(&node) {
                    self.pass_at(fault, at)?;
                } else if !records_type_of(kind, &node) {
                    self.volume.pass(ReadError::EntryType {
                        tree,
                        directory: dir.inode,
                        name: name.to_vec(),
                        inode: node.inode,
                    })?;
                }
                Ok(node)
            }
            ItemType::ROOT_ITEM => {
                let id = location.objectid;
                if !is_subvolume_id(id) {
                    self.volume.pass(ReadError::BadDirEntry {
                        tree,
                        inode: dir.inode,
                        fault: NOT_A_SUBVOLUME,
                        kind: location.kind.value(),
                    })?;
                } else if !records_directory(kind) {
                    // What the entry names is a directory wherever it leads, and an entry
                    // recording another type is two kinds of thing.
                    self.volume.pass(ReadError::EntryType {
                        tree,
                        directory: dir.inode,
                        name: name.to_vec(),
                        inode: id,
                    })?;
                }
                if is_subvolume_id(id)
                    && let Some(sub) = self.subvolume(id)
                {
                    let linked_here =
                        sub.parent == Some(tree) && sub.parent_dir == dir.inode && sub.name == name;
                    let root_dir = sub.root_dir;
                    if (linked_here || self.adrift.contains(&id)) && !self.rootless.contains(&id) {
                        return self.inode_reached(id, root_dir, Some(at));
                    }
                }
                let mut item = dir.item;
                item.mode = MODE_DIR | 0o755;
                item.size = 0;
                item.nbytes = 0;
                item.nlink = 1;
                Ok(Node {
                    tree,
                    inode: id,
                    item,
                    stub: true,
                })
            }
            other => Err(ReadError::BadDirEntry {
                tree,
                inode: dir.inode,
                fault: "the entry names neither an inode nor a subvolume",
                kind: other.value(),
            }),
        }
    }

    /// Go on past the name `path`, which leads nowhere, where the policy does: `err` is what
    /// following it met, and `below` says that its entry records a directory. Whatever else a
    /// step fails on stops the read it is part of.
    fn pass_over(&mut self, err: ReadError, path: &[u8], below: bool) -> Result<(), ReadError> {
        match err {
            ReadError::MissingInode { .. } | ReadError::BadDirEntry { .. } => {
                self.pass_at(err, path)
            }
            // The block that holds the name's inode does not read, which is the loss of what
            // is in the block and of nothing else.
            lost if self.volume.passes_lost(&lost) => {
                let anomaly = Anomaly::of(&lost);
                let detail = format!(
                    "{}: {}; {}",
                    crate::escape::printable(path),
                    anomaly.detail,
                    crate::walk::name_left_out(below)
                );
                self.volume.note(&Anomaly { detail, ..anomaly });
                Ok(())
            }
            other => Err(other),
        }
    }

    /// Keep `err`, which a read goes on past at the name `path`, among the deviations it
    /// passed, in words naming the path: the name is one no reader above this one can write,
    /// so nothing else of the read says where it was. An error where the policy refuses it.
    fn pass_at(&mut self, err: ReadError, path: &[u8]) -> Result<(), ReadError> {
        let anomaly = Anomaly::of(&err);
        if self.policy().is_fatal(anomaly.severity) {
            return Err(err);
        }
        let detail = format!("{}: {}", crate::escape::printable(path), anomaly.detail);
        self.volume.note(&Anomaly { detail, ..anomaly });
        Ok(())
    }

    /// Hold a directory's listing to naming each thing once, as a walk holds it: the first name
    /// listed twice is an error under a strict read, and each is kept as a deviation a lenient
    /// one passed.
    fn hold_names_distinct(&mut self, dir: &Node, entries: &[Entry]) -> Result<(), ReadError> {
        let mut held = HashSet::with_capacity(entries.len());
        for entry in entries {
            if !held.insert(entry.name.as_slice()) {
                self.volume.pass(ReadError::RepeatedName {
                    tree: dir.tree,
                    directory: dir.inode,
                    name: entry.name.clone(),
                })?;
            }
        }
        Ok(())
    }

    /// Where the tree of one subvolume begins.
    fn tree_root(&self, id: u64) -> Result<TreeRoot, ReadError> {
        self.subvolume(id)
            .map(|sub| sub.root)
            .ok_or(ReadError::MissingTree { objectid: id })
    }

    /// Every extent record of `node` that overlaps `[offset, end)`, in file order.
    ///
    /// Two descents rather than one per record: the first finds the record covering `offset`,
    /// which is the last one keyed at or before it, and the walk forward from there stops at
    /// the first record beyond the range. Reading from the middle of a file is what makes the
    /// first descent necessary — the record covering a position is keyed by where it *begins*,
    /// which is below the position asked for.
    fn extent_records(
        &mut self,
        node: &Node,
        offset: u64,
        end: u64,
    ) -> Result<Vec<ExtentRecord>, ReadError> {
        let root = self.tree_root(node.tree)?;
        let wanted = DiskKey::new(node.inode, ItemType::EXTENT_DATA, offset);
        let covering = self.volume.tree(root).find_placed_at_or_before(wanted)?;
        let from = match covering {
            Some((found, _))
                if found.key.objectid == node.inode && found.key.kind == ItemType::EXTENT_DATA =>
            {
                found.key
            }
            // Nothing at or before it belongs to this file, so the range begins at whatever
            // the file's first record is — and a file with none reads back as all zeros.
            _ => DiskKey::first_of(node.inode, ItemType::EXTENT_DATA),
        };
        let mut out = Vec::new();
        let mut failure = None;
        let until = DiskKey::new(node.inode, ItemType::EXTENT_DATA, u64::MAX);
        self.volume
            .tree(root)
            .for_each_placed_until((from, until), |key, data, place| {
                if key.objectid != node.inode
                    || key.kind != ItemType::EXTENT_DATA
                    || key.offset >= end
                {
                    return false;
                }
                match FileExtentItem::read_from(data) {
                    Ok(item) => {
                        out.push(ExtentRecord {
                            at: key.offset,
                            item,
                            raw: data.to_vec(),
                            place,
                        });
                        true
                    }
                    Err(e) => {
                        failure = Some((e.into(), key.offset, place.at, data.len()));
                        false
                    }
                }
            })?;
        let Some((e, at, held_at, len)) = failure else {
            return Ok(out);
        };
        // A record that does not read says nothing of how far it goes, so one in a listed byte
        // leaves in doubt all that was asked for from where it begins.
        let met = self.volume.listed_in(held_at, len);
        let from = at.max(offset);
        self.volume.hold_made(EXTENT, met, from, end - from)?;
        Err(e)
    }

    /// Copy whatever one extent record contributes to `out`, which covers `[offset, ..)` of the
    /// file.
    fn place_extent(
        &mut self,
        node: &Node,
        record: &ExtentRecord,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), ReadError> {
        let ExtentRecord {
            at,
            ref item,
            ref raw,
            place,
        } = *record;
        let bad = |fault: &'static str| ReadError::BadExtent {
            tree: node.tree,
            inode: node.inode,
            at,
            fault,
        };
        // Which encoding the bytes on the volume are in, and whether this build can undo it.
        // An algorithm the format has not defined and one this build carries no decoder for
        // are the same answer to a caller — the file cannot be read here — and the message
        // names which it was.
        let encoding = match decode::algorithm(item.compression) {
            None => None,
            Some(Some(algorithm)) if algorithm.available() => Some(algorithm),
            Some(_) => {
                return Err(ReadError::UnsupportedCompression {
                    tree: node.tree,
                    inode: node.inode,
                    compression: item.compression.to_u8(),
                });
            }
        };
        if item.encryption != 0 || item.other_encoding != 0 {
            return Err(ReadError::UnsupportedEncoding {
                tree: node.tree,
                inode: node.inode,
                encryption: item.encryption,
                other: item.other_encoding,
            });
        }

        // How much of the file this record claims, and where in `out` that lands. Both are
        // computed against the record's own declared length, which is a number the image
        // supplied — so every step of it is checked rather than assumed to fit.
        let covers = if item.kind.is_inline() {
            item.ram_bytes
        } else {
            item.num_bytes
        };
        let record_end = at
            .checked_add(covers)
            .ok_or_else(|| bad("the record's length runs past the end of the address space"))?;
        let start = at.max(offset);
        let stop = record_end.min(offset + out.len() as u64);
        if stop <= start {
            return Ok(());
        }
        let into = (start - offset) as usize;
        let len = (stop - start) as usize;
        let within = start - at;

        if item.kind.is_inline() {
            let stored = item.inline_data(raw)?;
            let held_at = place.at + record.head() as u64;
            if let Some(algorithm) = encoding {
                let met = self.volume.listed_in(held_at, stored.len());
                self.volume.hold_made(CONTENT, met, start, len as u64)?;
                // The record's own bytes are the stream, and what it expands to is the whole
                // of what the record covers — so the window is taken from the expansion at
                // the same position it would have been taken from the item.
                let whole = self.expand(node, at, item, algorithm, stored)?;
                hold_expansion(node, at, item, whole.produced)?;
                let from = within as usize;
                out[into..into + len].copy_from_slice(&whole.bytes[from..from + len]);
                return Ok(());
            }
            // The item's own length is what says how many bytes are there, and a record
            // claiming more than the item holds is refused rather than padded: padding it
            // would hand back zeros the file does not have.
            if (stored.len() as u64) < covers {
                return Err(bad("the record claims more bytes than the item holds"));
            }
            self.volume
                .hold_content(held_at + within, len as u64, start)?;
            let from = within as usize;
            out[into..into + len].copy_from_slice(&stored[from..from + len]);
            return Ok(());
        }

        // A hole and a preallocated extent both read back as zeros, which `out` already holds.
        if item.is_hole() {
            return Ok(());
        }
        if item.kind == ExtentKind::Prealloc {
            return match self.unasked(|reader| reader.written_though_unwritten(item)) {
                Some(fault) => self.volume.pass(bad(fault)),
                None => Ok(()),
            };
        }
        if item.kind != ExtentKind::Regular {
            return Err(bad("the record is of a shape this reader does not define"));
        }

        if let Some(algorithm) = encoding {
            // A compressed extent is undone whole: the bytes on the volume are one framed run
            // that expands to `ram_bytes`, and nothing inside it says where a position in the
            // file lands. So the extent is read, expanded, and the window taken from what it
            // expanded to — which is also why `offset` is measured against that length here
            // and against the stored length below.
            if item.disk_num_bytes > decode::MAX_COMPRESSED {
                return Err(bad(
                    "the extent stores more than this format compresses into",
                ));
            }
            // What an earlier read expanded it to answers where that read held it to the
            // checksums this file's is held to, met nothing on the way, and was steered by no
            // listed range. Whether it reaches as far as this file reads is asked each time.
            let key = (Stream::of(item), checksummed(node));
            let unlisted = self.volume.listed().is_empty();
            let mut read = None;
            if !unlisted || self.expanded.get(key).is_none() {
                let mut stored = vec![0u8; item.disk_num_bytes as usize];
                // The checksums cover the stream as the volume holds it, so it is held to them
                // before anything is made of it.
                let given = Given::Expanded {
                    place: start,
                    len: len as u64,
                };
                let met = self.volume.passed_deviations().met();
                self.read_held(node, item.disk_bytenr, &mut stored, &given)?;
                let whole = self.expand(node, at, item, algorithm, &stored)?;
                if unlisted && self.volume.passed_deviations().met() == met {
                    self.expanded.insert(key, whole);
                } else {
                    read = Some(whole);
                }
            }
            let whole = match &read {
                Some(whole) => whole,
                None => self
                    .expanded
                    .get(key)
                    .expect("held above, or just put there"),
            };
            hold_expansion(node, at, item, whole.produced)?;
            let skip = item
                .offset
                .checked_add(within)
                .ok_or_else(|| bad("the record begins past the end of the extent it names"))?;
            let last = skip
                .checked_add(len as u64)
                .ok_or_else(|| bad("the record's run leaves the extent it names"))?;
            if last > whole.bytes.len() as u64 {
                return Err(bad("the record's run leaves the extent it names"));
            }
            let from = skip as usize;
            out[into..into + len].copy_from_slice(&whole.bytes[from..from + len]);
            return Ok(());
        }

        // Where in the extent this record's bytes begin, plus how far into the record the
        // wanted run starts. Both are the image's numbers, and the sum must stay inside the
        // extent the record names — otherwise the read is of whatever follows it on the
        // volume, under this file's name.
        let skip = item
            .offset
            .checked_add(within)
            .ok_or_else(|| bad("the record begins past the end of the extent it names"))?;
        let last = skip
            .checked_add(len as u64)
            .ok_or_else(|| bad("the record's run leaves the extent it names"))?;
        if last > item.disk_num_bytes {
            return Err(bad("the record's run leaves the extent it names"));
        }
        let logical = item
            .disk_bytenr
            .checked_add(skip)
            .ok_or_else(|| bad("the record's address runs past the end of the address space"))?;
        // A checksum covers a whole sector, so the sectors the wanted run touches are read
        // whole — never past the extent — and the run is taken from them once they are held
        // to their checksums. A run that is whole sectors already is read where it is going.
        let sector = u64::from(self.volume.superblock().sectorsize);
        let lead = skip % sector;
        let covered = (lead + len as u64)
            .checked_next_multiple_of(sector)
            .ok_or_else(|| bad("the record's run leaves the extent it names"))?
            .min(item.disk_num_bytes - (skip - lead));
        if lead == 0 && covered == len as u64 {
            let given = Given::Stored {
                within: 0..len,
                place: start,
            };
            return self.read_held(node, logical, &mut out[into..into + len], &given);
        }
        let mut sectors = crate::io::file_buffer(covered)?;
        let given = Given::Stored {
            within: lead as usize..lead as usize + len,
            place: start,
        };
        self.read_held(node, logical - lead, &mut sectors, &given)?;
        out[into..into + len].copy_from_slice(&sectors[lead as usize..lead as usize + len]);
        Ok(())
    }

    /// The bytes one compressed extent expands to, whole.
    ///
    /// The buffer is the size the record declares, and that declaration is a number the image
    /// supplied — so it is held to what this format compresses in before a byte is allocated
    /// for it. A record claiming a gibibyte costs a refusal rather than a gibibyte.
    ///
    /// **An inline record's stream may expand to a whole sector.** The file is its first
    /// `ram_bytes`, and what follows is the rest of the sector it was compressed from. Observed:
    /// every inline extent a Linux 7.1 driver compressed with zlib, LZO or zstd, a file of 1 to
    /// 4095 bytes in a 4096-byte sector, expands to the whole sector, where `mkfs.btrfs`
    /// compresses the file's bytes alone. So an inline record is undone into a sector's room
    /// and holds to its own length within it.
    ///
    /// Whether the stream produces as much as the file reads is for [`hold_expansion`] to say.
    fn expand(
        &mut self,
        node: &Node,
        at: u64,
        item: &FileExtentItem,
        algorithm: Algorithm,
        stored: &[u8],
    ) -> Result<Expanded, ReadError> {
        if item.ram_bytes > decode::MAX_UNCOMPRESSED {
            return Err(ReadError::BadExtent {
                tree: node.tree,
                inode: node.inode,
                at,
                fault: "the record expands to more than this format compresses in",
            });
        }
        let sector_size = self.volume.superblock().sectorsize;
        let declared = item.ram_bytes as usize;
        let room = if item.kind.is_inline() {
            declared.max(sector_size as usize)
        } else {
            declared
        };
        let mut whole = vec![0u8; room];
        let produced = decode::decode(algorithm, stored, &mut whole, sector_size).map_err(|e| {
            ReadError::BadCompressedExtent {
                tree: node.tree,
                inode: node.inode,
                at,
                fault: e.to_string(),
            }
        })?;
        whole.truncate(declared);
        Ok(Expanded {
            bytes: whole,
            produced,
        })
    }
}

/// Whether the data of the file `node` is held to checksums: the filesystem records them for
/// every file whose inode does not say it has none.
fn checksummed(node: &Node) -> bool {
    !node
        .item
        .flags
        .contains(super::ondisk::InodeFlags::NODATASUM)
}

/// Hold what a compressed extent's stream expands to, `produced` bytes, to what the file `node`
/// reads of it through the record `item`, keyed `at` in the file.
///
/// **A regular extent's stream may stop at the file's end.** Its record declares a whole
/// number of sectors, and the stream may hold only the bytes the file has. Observed: the
/// pinned `mkfs.btrfs --compress zlib -r` writes a 4451-byte file's last extent as 8192
/// declared, its stream expanding to 4451, and `btrfs check --check-data-csum` and `btrfs
/// restore` both accept it. So a regular extent's stream holds to every byte the file reads
/// from it — from the record's offset into the extent up to the file's size — and what lies
/// past that and past the stream is zeros the file never reads.
///
/// A stream that stops inside what the file reads is refused rather than zero-filled, which
/// is the same rule the uncompressed inline path follows: the tail would be zeros the file
/// does not have.
///
/// The answer is the file's and not the extent's, so an extent two files share is held to each.
fn hold_expansion(
    node: &Node,
    at: u64,
    item: &FileExtentItem,
    produced: usize,
) -> Result<(), ReadError> {
    let declared = item.ram_bytes;
    let produced = produced as u64;
    let holds = if item.kind.is_inline() {
        produced >= declared
    } else {
        // The bytes of the extent the file reads: from the record's offset into it, for the
        // record's length or up to the file's end, whichever comes first.
        let read = item
            .num_bytes
            .min(node.item.size.saturating_sub(at))
            .saturating_add(item.offset);
        produced == declared || (produced < declared && produced >= read)
    };
    if holds {
        return Ok(());
    }
    Err(ReadError::BadCompressedExtent {
        tree: node.tree,
        inode: node.inode,
        at,
        fault: format!("it expands to {produced} bytes and the record declares {declared}"),
    })
}

/// What a finding calls the entries of a directory.
const STORAGE: &str = "the directory's storage";

/// What a listing of directory `inode` of `tree` says of a block it goes on past, given the
/// sentence that names the block: under the directory's `path` where the read knows it.
fn names_missing((tree, inode): (u64, u64), path: Option<&[u8]>) -> impl Fn(&str) -> String {
    let path = path.map(<[u8]>::to_vec);
    move |block| {
        let detail = format!("{block}{}", crate::walk::NAMES_MISSING);
        match &path {
            Some(path) => crate::walk::said_of(path, &detail),
            None => format!("{}: inode {inode}: {detail}", tree_name(tree)),
        }
    }
}

/// What a refusal calls the bytes of a file.
const CONTENT: &str = "the file's content";

/// What a refusal calls a record of where a run of a file is.
const EXTENT: &str = "the record of the file's extent";

/// One record of where a run of a file is.
struct ExtentRecord {
    /// Where in the file the run begins, which is what the record is keyed by.
    at: u64,
    item: FileExtentItem,
    /// The whole record, with the run's bytes behind it where it holds them itself.
    raw: Vec<u8>,
    /// Where the record was read from.
    place: Place,
}

impl ExtentRecord {
    /// How many bytes of the record say where the run is, and not what it holds.
    fn head(&self) -> usize {
        if self.item.kind.is_inline() {
            FileExtentItem::INLINE_DATA_START
        } else {
            FileExtentItem::SIZE
        }
    }
}

/// One record of the checksum tree.
struct ChecksumRun {
    /// The logical address it covers from, and the one it covers to.
    from: u64,
    to: u64,
    /// A digest for each sector, packed at the algorithm's own length.
    digests: Vec<u8>,
    /// Where they were read from.
    place: Place,
    /// Which of their bytes a read has held a sector to.
    used: Option<std::ops::Range<usize>>,
}

/// What a file is given of a run of whole sectors read for it.
enum Given {
    /// The bytes `within` the run as they are, the file's from byte `place` on.
    Stored {
        within: std::ops::Range<usize>,
        place: u64,
    },
    /// The file's `len` bytes from `place` on, out of what the whole run expands to.
    Expanded { place: u64, len: u64 },
}

/// Which copy each sector of a run was read from.
struct Sectors {
    /// Where each copy of the run begins on the device.
    places: Vec<u64>,
    /// The copy the run was read from.
    taken: usize,
    /// Each sector read from another: where in the run it begins, its length, and its copy.
    elsewhere: BTreeMap<usize, (usize, usize)>,
}

impl Sectors {
    /// The run, `len` bytes long, as the runs of it that lie together on the device: where in it
    /// each begins, its length, and where it lies.
    fn runs(&self, len: usize) -> Vec<(usize, usize, u64)> {
        let mut out = Vec::new();
        let mut from = 0;
        let mut add = |at: usize, end: usize, copy: usize| {
            if at < end {
                out.push((at, end - at, self.places[copy] + at as u64));
            }
        };
        for (&at, &(len, copy)) in &self.elsewhere {
            add(from, at, self.taken);
            add(at, at + len, copy);
            from = at + len;
        }
        add(from, len, self.taken);
        out
    }
}

/// What is wrong with an entry naming a tree that is one of the filesystem's own.
const NOT_A_SUBVOLUME: &str = "the entry names a tree that is not a subvolume's";

/// What is wrong with an entry a directory's listing holds and a lookup of its name does not find.
const LISTED_NOT_FOUND: &str = "is listed, and is not found by its name";

/// What is wrong with an entry a lookup of its name finds and the directory's listing does not
/// hold.
const FOUND_NOT_LISTED: &str = "is found by its name, and is not listed";

/// What is wrong with an entry whose two copies are not one entry.
const NAMES_TWO_THINGS: &str =
    "names one thing where it is found by its name and another where it is listed";

/// The two copies of the entry `name` of directory `dir` disagreeing, as `fault` says.
fn entry_copies(dir: &Node, name: &[u8], fault: &'static str) -> ReadError {
    ReadError::EntryCopies {
        tree: dir.tree,
        directory: dir.inode,
        name: name.to_vec(),
        fault,
    }
}

/// What is wrong with the file type `node` records, where it names none.
fn typeless(node: &Node) -> Option<ReadError> {
    let file_type = node.item.mode_type();
    entry_type_of(file_type)
        .is_none()
        .then_some(ReadError::BadInodeType {
            tree: node.tree,
            inode: node.inode,
            file_type,
        })
}

/// Whether an entry recording `kind` agrees with what `node`, which it names, is. An entry that
/// records no type says nothing to disagree with, and neither does a mode that names none.
fn records_type_of(kind: DirEntryType, node: &Node) -> bool {
    kind == DirEntryType::Unknown
        || entry_type_of(node.item.mode_type()).is_none_or(|is| is == kind)
}

/// Whether an entry recording `kind` agrees with naming a directory, which is what an entry
/// naming a subvolume names: the linked subvolume's root, or the empty directory standing for
/// one linked elsewhere. An entry that records no type says nothing to disagree with.
fn records_directory(kind: DirEntryType) -> bool {
    matches!(kind, DirEntryType::Dir | DirEntryType::Unknown)
}

/// What `err` says of the data of `node`, as a deviation naming the file.
fn data_anomaly(node: &Node, err: &ReadError) -> Anomaly {
    let anomaly = Anomaly::of(err);
    Anomaly {
        tree: Some(node.tree),
        detail: format!(
            "{}: inode {}: {}",
            tree_name(node.tree),
            node.inode,
            anomaly.detail
        ),
        ..anomaly
    }
}

/// How many bytes of items one run of a scan's filesystem-view pass holds before judging them.
/// A test's trees are a few items long, and a few items a run take each through several runs.
const VIEW_BATCH: usize = if cfg!(test) { 512 } else { 1 << 20 };

/// What an item costs a run beyond its data: its key, and the vector holding the data.
const VIEW_ITEM_OVERHEAD: usize = 64;

/// What a scan's filesystem-view pass holds while it reads one tree in key order: the object
/// the items in hand belong to, and what has been seen of it.
struct ViewState {
    /// The subvolume whose tree is being read.
    tree: u64,
    /// Its root directory, which the tree above names.
    root_dir: u64,
    /// The object the items being read belong to. Zero before the first.
    inode: u64,
    /// Its inode record, once met.
    item: Option<InodeItem>,
    /// The entries found by name under it: what each names, and whether the listing has
    /// reached it. Ordered, so what a report says of them is in one order every run.
    by_name: BTreeMap<Vec<u8>, NamedEntry>,
    /// Whether any entry, by name or by position, was recorded under it.
    has_entries: bool,
    /// What the extent records read of it cover, or [`None`] once one does not parse.
    coverage: Option<Coverage>,
    /// Whether any record of a name of it has been met.
    named: bool,
    /// Every directory of the tree an entry has named, and the root directory, which the
    /// tree above names.
    named_dirs: HashSet<u64>,
}

/// One entry of a directory as its lookup copy holds it.
struct NamedEntry {
    location: DiskKey,
    kind: DirEntryType,
    /// Whether the directory's listing copy of the entry has been met.
    listed: bool,
}

impl ViewState {
    fn new(tree: u64, root_dir: u64) -> Self {
        Self {
            tree,
            root_dir,
            inode: 0,
            item: None,
            by_name: BTreeMap::new(),
            has_entries: false,
            coverage: None,
            named: false,
            named_dirs: HashSet::from([root_dir]),
        }
    }

    /// Start on the object `inode`.
    fn begin(&mut self, inode: u64, coverage: Coverage) {
        self.inode = inode;
        self.item = None;
        self.by_name.clear();
        self.has_entries = false;
        self.coverage = Some(coverage);
        self.named = false;
    }

    /// Report something the records of this tree say that no single read would refuse.
    fn say(&self, scan: &mut Scan, severity: Severity, detail: String) {
        scan.at(
            Category::Item,
            severity,
            Some(self.tree),
            None,
            format!("{}: {detail}", tree_name(self.tree)),
        );
    }

    /// Report what a read of this tree would have stopped at, in the words it would have
    /// used.
    fn refused(&self, scan: &mut Scan, err: &ReadError) {
        let (category, severity) = match walk_anomaly(err) {
            source @ (Category::Source, _) => source,
            (_, severity) => (Category::Item, severity),
        };
        scan.at(
            category,
            severity,
            Some(self.tree),
            None,
            format!("{}: {err}", tree_name(self.tree)),
        );
    }

    /// The entries one directory item holds: each name, what it names, and the type recorded.
    /// An item that does not frame is reported, and the entries ahead of the fault kept.
    fn framed(&self, scan: &mut Scan, data: &[u8]) -> Vec<(Vec<u8>, DiskKey, DirEntryType)> {
        let mut entries = Vec::new();
        let framed = for_each_packed::<DirItem, _>(data, |head, tail| {
            let (name, _) = head.split(tail);
            entries.push((name.to_vec(), head.location, head.kind));
            true
        });
        if let Err(e) = framed {
            self.refused(scan, &e.into());
        }
        entries
    }
}

/// The type a directory entry records for an inode of this `S_IFMT` value, or [`None`] where
/// the value names no file type.
const fn entry_type_of(mode_type: u32) -> Option<DirEntryType> {
    Some(match mode_type {
        MODE_REG => DirEntryType::RegFile,
        MODE_DIR => DirEntryType::Dir,
        MODE_LNK => DirEntryType::Symlink,
        MODE_CHR => DirEntryType::CharDev,
        MODE_BLK => DirEntryType::BlockDev,
        MODE_FIFO => DirEntryType::Fifo,
        MODE_SOCK => DirEntryType::Socket,
        _ => return None,
    })
}

/// The checksum field the checksum tree records for one sector: the digest at its front, and
/// zeros after it, as [`ChecksumType::field`](super::ondisk::ChecksumType::field) writes one.
type ChecksumField = [u8; CSUM_FIELD_LEN];

/// How much of an extent [`Reader::verify_data`] reads and holds to its checksums at once.
const VERIFY_WINDOW: usize = 1 << 20;

/// How much of a file is held in memory at once while it is streamed. A megabyte, which is
/// large enough that the per-call descent is amortized and small enough to be nothing.
const STREAM_BUFFER: usize = 1 << 20;

/// Every subvolume the root tree records, the top-level tree first.
///
/// Three item types in one pass over the root tree, because they are three views of the same
/// thing: a `ROOT_ITEM` says where a tree is, a `ROOT_BACKREF` says which subvolume it appears
/// in and under what name, a `ROOT_REF` says the same from that subvolume's side, and everything
/// else in the tree is one of the filesystem's own trees rather than a subvolume.
///
/// A subvolume comes back unlinked: which of its records of the entry it is linked by holds is
/// a question about the entry, which [`Reader::settle_subvolumes`] asks, and so is whether one
/// whose root item counts no reference is being deleted, which
/// [`Reader::settle_unreferenced`] asks.
fn read_subvolumes<R: Read + Seek>(volume: &mut Volume<R>) -> Result<Gathered, ReadError> {
    let root_tree = volume.root_tree();
    let mut items: BTreeMap<u64, (RootItem, TreeRoot)> = BTreeMap::new();
    let mut being_deleted = BTreeSet::new();
    let mut unreferenced = BTreeSet::new();
    let mut links: BTreeMap<u64, Links> = BTreeMap::new();
    let mut failure = None;
    let (listed, mut met) = (volume.asked(), Vec::new());
    volume.tree(root_tree).for_each_placed(|key, data, place| {
        if !is_subvolume_id(key.objectid) {
            return true;
        }
        met.extend(listed.within(place.at, data.len() as u64));
        match key.kind {
            ItemType::ROOT_ITEM => match RootItem::read_from(data) {
                // A subvolume being deleted: a drop of its tree has begun and records how far
                // it got. Documented: a deleted subvolume's tree is freed in the background, so
                // after an unclean unmount part of it may already be gone. It is no subvolume
                // of the filesystem, and its blocks are not read.
                Ok(item) if item.drop_progress.objectid != 0 => {
                    being_deleted.insert(key.objectid);
                    true
                }
                Ok(item) => {
                    // No reference holds it: being deleted too, unless an entry links it,
                    // which is a question about the entry.
                    if item.refs == 0 {
                        unreferenced.insert(key.objectid);
                    }
                    links.entry(key.objectid).or_default().count = item.refs;
                    let root = TreeRoot {
                        objectid: key.objectid,
                        bytenr: item.bytenr,
                        level: item.level,
                        generation: item.generation,
                    };
                    items.insert(key.objectid, (item, root));
                    true
                }
                Err(e) => {
                    failure = Some(ReadError::BadRootItem {
                        objectid: key.objectid,
                        source: e,
                    });
                    false
                }
            },
            // The child's own copy of the link, so the parent is the key's offset and one
            // pass over the tree finds every subvolume's parent without a second descent; and
            // the parent's copy, keyed by the two the other way round.
            ItemType::ROOT_BACKREF | ItemType::ROOT_REF => {
                let own = key.kind == ItemType::ROOT_BACKREF;
                let (child, parent) = if own {
                    (key.objectid, key.offset)
                } else {
                    (key.offset, key.objectid)
                };
                let framed = for_each_packed::<RootRef, _>(data, |head, name| {
                    let held = links.entry(child).or_default();
                    let link = Link {
                        parent,
                        dir: head.dirid,
                        sequence: head.sequence,
                        name: name.to_vec(),
                    };
                    if own {
                        held.own.push(link);
                    } else {
                        held.parents.push(link);
                    }
                    true
                });
                match framed {
                    Ok(()) => true,
                    Err(e) => {
                        failure = Some(e.into());
                        false
                    }
                }
            }
            _ => true,
        }
    })?;
    if let Some(e) = failure {
        return Err(e);
    }
    volume.hold_tree_record(root_tree.objectid, None, A_RECORD, &met)?;

    let unidentified = items
        .iter()
        .filter(|(_, (item, _))| !item.second_half_holds())
        .map(|(&id, _)| id)
        .collect();
    let mut out: Vec<Subvolume> = items
        .into_iter()
        .map(|(id, (item, root))| {
            // The identifiers and the times are in the half of the item that may be from an
            // earlier state, or absent from an item of the format's first form. Where it does
            // not hold they are the values that record none was set.
            let holds = item.second_half_holds();
            let identity = |uuid| if holds { uuid } else { [0; 16] };
            let time = |time| {
                if holds { time } else { Timestamp::from_secs(0) }
            };
            Subvolume {
                id,
                root,
                root_dir: item.root_dirid,
                read_only: item.flags.contains(RootFlags::SUBVOL_RDONLY),
                uuid: identity(item.uuid),
                parent_uuid: identity(item.parent_uuid),
                otime: time(item.otime),
                ctime: time(item.ctime),
                received_uuid: identity(item.received_uuid),
                stime: time(item.stime),
                rtime: time(item.rtime),
                parent: None,
                parent_dir: 0,
                name: Vec::new(),
            }
        })
        .collect();
    out.sort_by_key(|sub| (sub.id != objectid::FS_TREE, sub.id));
    Ok(Gathered {
        subvolumes: out,
        links,
        being_deleted,
        unreferenced,
        unidentified,
    })
}

/// What the root tree says of the filesystem's subvolumes.
struct Gathered {
    /// Every subvolume the filesystem has, the top-level tree first and the rest in id order.
    subvolumes: Vec<Subvolume>,
    /// What the root tree says of where each is linked, by the subvolume's id.
    links: BTreeMap<u64, Links>,
    /// The ids whose root item says a drop of the subvolume's tree has begun, which are no
    /// subvolume of the filesystem and whose trees are not read.
    being_deleted: BTreeSet<u64>,
    /// The ids, among the subvolumes, whose root item counts no reference to the subvolume:
    /// being deleted where no entry links it.
    unreferenced: BTreeSet<u64>,
    /// The ids whose root item is of the form that records no identifier, or records one
    /// from an earlier state.
    unidentified: BTreeSet<u64>,
}

/// The directory entry one record says a subvolume is linked by.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Link {
    /// The subvolume the entry is in.
    parent: u64,
    /// The directory of it holding the entry.
    dir: u64,
    /// The entry's place in the directory's listing.
    sequence: u64,
    /// The name the entry is under.
    name: Vec<u8>,
}

/// What the root tree says of where one subvolume is linked.
#[derive(Default)]
struct Links {
    /// The subvolume's own records.
    own: Vec<Link>,
    /// The records other subvolumes keep of it.
    parents: Vec<Link>,
    /// How many of those there are, by the subvolume's root item.
    count: u32,
}

/// The subvolume the filesystem asks to be mounted at, or [`None`] where nothing has said.
///
/// It is a directory entry rather than a field: the root tree has a directory of its own, and
/// the entry named `default` in it is what a mount follows.
fn read_default_subvolume<R: Read + Seek>(
    volume: &mut Volume<R>,
) -> Result<Option<u64>, ReadError> {
    let root_tree = volume.root_tree();
    let key = DiskKey::new(
        objectid::ROOT_TREE_DIR,
        ItemType::DIR_ITEM,
        name_hash(b"default"),
    );
    let Some(found) = volume.tree(root_tree).find_exact(key)? else {
        return Ok(None);
    };
    let mut id = None;
    for_each_packed::<DirItem, _>(&found.data, |head, tail| {
        let (name, _) = head.split(tail);
        if name == b"default" && head.location.kind == ItemType::ROOT_ITEM {
            id = Some(head.location.objectid);
            return false;
        }
        true
    })?;
    Ok(id)
}

/// What this family supplies to the crate's shared path resolution: a hashed lookup to find a
/// name in a directory, and the pair that names an inode to come back to.
///
/// The ascent a `..` component makes is the shared resolution's, and this family is the reason
/// it holds directories rather than inode numbers: an inode number means one thing in one
/// subvolume's tree and something else in another, so a path that descends into a subvolume and
/// ascends back out of it needs the tree it came from as much as the number.
impl<R: Read + Seek> crate::resolve::Resolve for Reader<R> {
    /// A subvolume and an inode number, which is what [`Reader::inode`] takes and what a node
    /// is identified by anywhere in this family.
    type Ancestor = (u64, u64);
    type Node = Node;
    type Error = ReadError;

    fn root_node(&mut self) -> Result<Node, ReadError> {
        self.root()
    }

    fn ancestor_of(&self, node: &Node) -> (u64, u64) {
        (node.tree, node.inode)
    }

    fn node_at(&mut self, (tree, inode): (u64, u64)) -> Result<Node, ReadError> {
        // The record was held to the listed ranges on the way down.
        self.unasked(|reader| reader.inode_record(tree, inode))
    }

    fn is_directory(&self, node: &Node) -> bool {
        node.is_dir()
    }

    fn find_name(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Node>, ReadError> {
        // One descent per component rather than a listing per directory: a name is found
        // through the `DIR_ITEM` keyed by its own hash. A component naming a subvolume steps
        // into that subvolume's tree, which is what makes a path across the boundary one path.
        let Some(entry) = self.find_entry(dir, name)? else {
            return Ok(None);
        };
        Ok(Some(self.step(dir, &entry)?))
    }

    fn read_link(&mut self, node: &Node, path: &[u8]) -> Result<Option<Vec<u8>>, ReadError> {
        if !node.is_symlink() {
            return Ok(None);
        }
        // A target longer than a path can be is refused before it is read, so a crafted size
        // cannot make one link allocate more than a path's worth.
        if node.item.size > MAX_PATH as u64 {
            return Err(self.not_found(path));
        }
        Ok(Some(self.link_target(node)?))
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

    fn too_many_links(&self, path: &[u8]) -> ReadError {
        ReadError::SymlinkLoop {
            path: path.to_vec(),
        }
    }
}

/// What a walk keeps of a name it has reached and not yet visited: the directory holding it, the
/// file type its entry records, and the key of what it names.
type Pending = (Node, DirEntryType, DiskKey);

/// What this family supplies to the crate's shared depth-first walk: what sits on the frontier,
/// what identifies a directory, and how a directory's names are read.
///
/// The three bounds a walk of an untrusted tree needs — the cycle, the frontier, the depth —
/// are the shared walk's and not restated here. What is this family's alone is that a frontier
/// element carries **the subvolume its parent was in**: a location naming an inode is an inode
/// of that same tree, and one naming a root is where another tree begins.
impl<R: Read + Seek> crate::walk::Walk for Reader<R> {
    /// What a name reached and not yet visited keeps: the directory holding it, and the key of
    /// what it names.
    ///
    /// The node itself is not kept. The frontier holds every name reached and not yet visited,
    /// and re-reading an inode is one descent — so what rides here is the least that can find
    /// it again: the holding directory's node is a copy of a few words, and it is what says
    /// whether an entry naming a subvolume is the one the subvolume is linked by. The file
    /// type the entry records rides along, to be held to what the inode records.
    type Keep = Pending;
    type Entry = WalkEntry;
    type Key = (u64, u64);
    type Error = ReadError;

    fn cap(&mut self) -> usize {
        self.limits().max_walk_entries
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, ReadError> {
        let root = self.root()?;
        let children = self.pending_children(&root, &Rc::from(&[][..]))?;
        Ok((children, vec![(root.tree, root.inode)]))
    }

    fn resolve(
        &mut self,
        pending: crate::walk::Unjoined<Pending>,
    ) -> Result<Option<WalkEntry>, ReadError> {
        let (dir, kind, location) = *pending.keep();
        let name = pending.name().to_vec();
        let (path, _) = pending.into_joined();
        let reached = self.at_location(&dir, &name, kind, location, &path);
        match reached {
            Ok(node) => Ok(Some(WalkEntry { path, node })),
            Err(e) => {
                self.pass_over(e, &path, kind == DirEntryType::Dir)?;
                Ok(None)
            }
        }
    }

    fn repeated(&mut self, entry: &WalkEntry) -> Result<(), ReadError> {
        self.volume.pass(ReadError::RepeatedDirectory {
            tree: entry.node.tree,
            inode: entry.node.inode,
        })
    }

    fn descend_key(&self, entry: &WalkEntry) -> Option<(u64, u64)> {
        // A stub holds nothing to descend into, and its pair names a subvolume rather than an
        // inode of its tree.
        let node = &entry.node;
        (node.is_dir() && !node.stub).then_some((node.tree, node.inode))
    }

    fn children(
        &mut self,
        entry: &WalkEntry,
    ) -> Result<Vec<crate::walk::Unjoined<Pending>>, ReadError> {
        self.pending_children(&entry.node, &Rc::from(entry.path.as_slice()))
    }

    fn repeated_name(&mut self, pending: &crate::walk::Unjoined<Pending>) -> Result<(), ReadError> {
        let (dir, ..) = pending.keep();
        self.volume.pass(ReadError::RepeatedName {
            tree: dir.tree,
            directory: dir.inode,
            name: pending.name().to_vec(),
        })
    }

    fn too_large(limit: usize) -> ReadError {
        ReadError::WalkTooLarge { limit }
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        Some(self.volume.passed_deviations_mut())
    }
}

/// Everything a walk through the shared surface can fail on, kept apart until it ends.
type WalkFail<E> = crate::tree::WalkFail<ReadError, E>;

impl<E> From<ReadError> for WalkFail<E> {
    fn from(err: ReadError) -> Self {
        WalkFail::Read(err)
    }
}

impl From<ReadError> for TreeError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Io { kind, message } => TreeError::source(Family::Btrfs, kind, message),
            ReadError::FileTooLarge { .. } => {
                TreeError::limit(Family::Btrfs, Bound::FileBytes, &err)
            }
            ReadError::TooManyEntries { .. } | ReadError::WalkTooLarge { .. } => {
                TreeError::limit(Family::Btrfs, Bound::Entries, &err)
            }
            ReadError::PathTooLong { .. } => {
                TreeError::limit(Family::Btrfs, Bound::PathBytes, &err)
            }
            // A filesystem that is entirely well-formed and beyond this build. Every one of
            // these names what it would take to read it, which is what the shared frame calls
            // unsupported rather than malformed.
            ReadError::UnsupportedFeatures { .. }
            | ReadError::UnsupportedChecksum { .. }
            | ReadError::UnsupportedProfile { .. }
            | ReadError::UnsupportedCompression { .. }
            | ReadError::UnsupportedEncoding { .. }
            | ReadError::MultiDevice { .. } => TreeError::Unsupported {
                family: Family::Btrfs,
                detail: err.to_string(),
            },
            ReadError::BadRange(_) => TreeError::BadRange {
                family: Family::Btrfs,
                detail: err.to_string(),
            },
            other => TreeError::Malformed {
                family: Family::Btrfs,
                detail: other.to_string(),
            },
        }
    }
}

impl<R: Read + Seek> FsTree for Reader<R> {
    type Node = Node;

    fn family(&self) -> Family {
        Family::Btrfs
    }

    fn max_file_bytes(&self) -> u64 {
        self.limits().max_file_bytes
    }

    fn content_unit(&self) -> u64 {
        u64::from(self.volume.superblock().sectorsize)
    }

    fn passed_deviations(&self) -> &PassedDeviations {
        self.volume.passed_deviations()
    }

    fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
        let policy = self.policy();
        crate::tree::read_on_past(policy, self.volume.passed_deviations_mut(), error)
    }

    fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, TreeEntry<Node>) -> Result<(), E>,
    {
        // Which nodes two names are both for, assigned as the walk meets them. The pair
        // `(subvolume, inode)` is what identifies a node here and a shared identity is one
        // number, so the mapping cannot be arithmetic: inode 257 exists in every subvolume,
        // and a scheme that mixed the two into one integer would claim two unrelated files
        // were hard links to each other.
        let mut shared: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        let part = self.part.clone();
        self.walk_within::<WalkFail<E>, _>(part.as_ref(), |reader, entry| {
            let node = entry.node;
            let Some(kind) = reader.shown_at(&entry.path, &node)? else {
                return Ok(());
            };
            let mut out = TreeEntry::new(entry.path, kind, node);
            // A directory has one name by construction, so its link count says nothing and it
            // is never a second name for anything. Only a node the image says has more than
            // one name carries an identity, which keeps a sink's table down to the tree's
            // actual links rather than a path per file in it.
            if !matches!(kind, NodeKind::Directory) && node.item.nlink > 1 {
                let next = shared.len() as u64;
                out = out.shared(*shared.entry((node.tree, node.inode)).or_insert(next));
            }
            visit(reader, out).map_err(WalkFail::Visitor)
        })
        .map_err(WalkFail::into_caller)
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    fn stat(&mut self, node: &Node, _synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        // Nothing is synthesized. btrfs records an owner, a group, a mode, and four times of
        // full nanosecond resolution, so every property the shared frame carries is one this
        // filesystem holds — and the caller's fallbacks are ignored rather than mixed in.
        // The mode's file-type bits are the node's kind, which the walk reports; the
        // metadata carries the twelve below them.
        Ok(Attributes::read(node.metadata(), self.xattrs(node)?))
    }

    fn read_bytes(&mut self, node: &Node, offset: u64, buf: &mut [u8]) -> Result<usize, TreeError> {
        Ok(Reader::read_into(self, node, offset, buf)?)
    }

    fn link_target(&mut self, node: &Node) -> Result<Vec<u8>, TreeError> {
        Ok(Reader::link_target(self, node)?)
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<Node>, TreeError> {
        let node = self.lookup(path).map_err(|e| match e {
            ReadError::NotFound { .. }
            | ReadError::NotADirectory { .. }
            | ReadError::SymlinkLoop { .. } => TreeError::not_found(Family::Btrfs, path),
            other => TreeError::from(other),
        })?;
        let kind = node_kind(&node)?;
        Ok(Child::new(crate::tree::last_name(path), kind, node))
    }

    fn list(&mut self, dir: &Node) -> Result<Vec<Child<Node>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Btrfs));
        }
        let entries = self.read_dir(dir)?;
        self.hold_names_distinct(dir, &entries)?;
        let entries = entries.into_iter().map(|e| (e.name.clone(), e));
        let mut out = Vec::new();
        for (name, entry) in crate::tree::listed(Family::Btrfs, self.policy(), entries)? {
            // Through the entry's own key, which is a subvolume's root where the entry names
            // one: a listing crosses into a subvolume as a walk does, and passes over what one
            // passes over.
            let node = match self.step(dir, &entry) {
                Ok(node) => node,
                Err(e) => {
                    self.pass_over(e, &name, entry.kind == DirEntryType::Dir)?;
                    continue;
                }
            };
            // A node that is no kind of file was held to the policy, under its name, as the
            // step reached it.
            if let Ok(kind) = node_kind(&node) {
                out.push(Child::new(name, kind, node));
            }
        }
        Ok(out)
    }

    fn child(&mut self, dir: &Node, name: &[u8]) -> Result<Option<Child<Node>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Btrfs));
        }
        let met = self.volume.passed_deviations().met();
        let mut entry = self.find_entry(dir, name)?;
        // The two copies of the entry may not be one, and a walk goes by what is listed.
        if self.volume.passed_deviations().met() != met && !dir.stub {
            entry = self.find_listed(dir, name)?;
        }
        let Some(entry) = entry else {
            return Ok(None);
        };
        let node = self.step(dir, &entry)?;
        Ok(Some(Child::new(name.to_vec(), node_kind(&node)?, node)))
    }

    /// In sectors: the device's size, and the superblock's account of what is free, which is
    /// logical. The superblock counts the bytes its extents use once each, so the free count
    /// is the device's size less those: a tree block a DUP profile stores twice is counted
    /// once, and the device holds that many fewer sectors unused than this says.
    fn usage(&mut self) -> Result<Usage, TreeError> {
        let sb = self.volume.superblock();
        let unit = u64::from(sb.sectorsize);
        // An earlier root's record keeps the totals of its own transaction.
        let (total, used) = self
            .volume
            .earlier_root()
            .map_or((sb.total_bytes, sb.bytes_used), |backup| {
                (backup.total_bytes, backup.bytes_used)
            });
        Ok(Usage::new(
            unit,
            total / unit,
            total.saturating_sub(used) / unit,
        ))
    }
}

impl<R: Read + Seek> Reader<R> {
    /// What `node` is, which a walk reached at `path`, or [`None`] where the walk goes on
    /// without the name.
    fn shown_at(&mut self, path: &[u8], node: &Node) -> Result<Option<NodeKind>, ReadError> {
        let kind = match node_kind(node) {
            Ok(kind) => kind,
            // The root is the tree itself, so there is nothing to go on to past it.
            Err(e) if path.is_empty() => return Err(e),
            // A name whose inode is no kind of file, which no sink can write. The walk held
            // it to the policy as it reached the inode and kept it under its path, so one
            // that arrives here is one a lenient read goes on past.
            Err(_) => return Ok(None),
        };
        // A link whose target begins with a NUL has no target a sink can write. A strict
        // read refuses it where the target is read; a lenient one goes on past the name and
        // says where. Whatever else reading the target meets is met again where a sink
        // reads it, as is a target longer than a path.
        if matches!(kind, NodeKind::Symlink)
            && self.policy() == ReadPolicy::Lenient
            && node.item.size <= MAX_PATH as u64
            && let Ok((target, Some(fault))) = self.stored_target(node)
            && target.is_empty()
        {
            self.pass_at(fault, path)?;
            return Ok(None);
        }
        Ok(Some(kind))
    }
}

/// What a node is, in the shared frame's words: the one projection a walk, a lookup and a
/// listing all go through.
fn node_kind(node: &Node) -> Result<NodeKind, ReadError> {
    let item = &node.item;
    NodeKind::from_mode(item.mode as u16, item.size, item.device()).ok_or(ReadError::BadInodeType {
        tree: node.tree,
        inode: node.inode,
        file_type: item.mode_type(),
    })
}

/// The `S_IFMT` value of a character-special device node.
const MODE_CHR: u32 = mode::CHR as u32;
/// The `S_IFMT` value of a block-special device node.
const MODE_BLK: u32 = mode::BLK as u32;
/// The `S_IFMT` value of a named pipe.
const MODE_FIFO: u32 = mode::FIFO as u32;
/// The `S_IFMT` value of a Unix-domain socket node.
const MODE_SOCK: u32 = mode::SOCK as u32;

/// Whether an id in the root tree names a subvolume rather than one of the filesystem's own
/// trees.
///
/// The top-level tree has a fixed id below the free range, and every other subvolume is inside
/// it. The relocation trees sit at the top of the range and are neither.
const fn is_subvolume_id(objectid: u64) -> bool {
    objectid == objectid::FS_TREE
        || (objectid >= objectid::FIRST_FREE && objectid <= objectid::LAST_FREE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::forge::{
        CSUM_TREE_AT, DATA_AT, DATA_BYTE, FS_TREE_AT, Forge, NODE_SIZE, ROOT_DIR, TIME,
        addressed_extent, compressed_extent, csum_root, csum_tree, entry, fs_tree, inline_extent,
        inode_holding, inode_item, inode_ref, leaf, node, root_item,
    };
    use crate::btrfs::ondisk::{Compression, InodeFlags};
    use crate::btrfs::scan::Anomaly;

    /// Where a second subvolume's tree sits in the forged image.
    const SUB_TREE_AT: u64 = FS_TREE_AT + NODE_SIZE as u64;

    /// The first of the addresses past every block these gates name.
    const SPARE_AT: u64 = FS_TREE_AT + 8 * NODE_SIZE as u64;

    /// The id a nested subvolume takes.
    const SUB_ID: u64 = 257;

    /// A filesystem whose root directory holds `items`, and nothing else.
    ///
    /// What each gate below builds for itself: the filesystem that is wrong in the way that
    /// gate is about. The one that is right is `Forge::populated`.
    ///
    /// One sector of [`DATA_BYTE`] sits at the data address, and the checksum tree vouches for
    /// it, so a gate whose file names that sector reads it as a filesystem's own would be read.
    fn a_filesystem_holding(items: Vec<(DiskKey, Vec<u8>)>) -> Forge {
        a_checksummed_filesystem_holding(items, &[DATA_BYTE; 4096], &[DATA_BYTE; 4096])
    }

    /// One file at `/name`, of `mode`, `size` bytes long, whose bytes `record` describes.
    fn a_file(name: &[u8], mode: u32, size: u64, record: Vec<u8>) -> Vec<(DiskKey, Vec<u8>)> {
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(mode, size, 1),
            ),
            (DiskKey::new(257, ItemType::EXTENT_DATA, 0), record),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            name,
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        items
    }

    /// The same, with a subvolume mounted at `/nested` and a file inside it.
    fn a_filesystem_with_a_subvolume() -> Forge {
        a_filesystem_with_a_subvolume_and(Vec::new())
    }

    /// The same, with `extra` among the top-level tree's items.
    fn a_filesystem_with_a_subvolume_and(extra: Vec<(DiskKey, Vec<u8>)>) -> Forge {
        let mut top = the_top_level_items();
        top.extend(extra);
        a_filesystem_with_a_subvolume_under(top)
    }

    /// The top-level tree's items of the filesystem above: a file, and the entry the subvolume
    /// is linked by.
    fn the_top_level_items() -> Vec<(DiskKey, Vec<u8>)> {
        let mut top = vec![
            (
                DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            ),
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 3, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                inline_extent(b"up\n"),
            ),
        ];
        top.extend(entry(
            ROOT_DIR,
            2,
            b"above",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        // The entry a subvolume is mounted at names a `ROOT_ITEM`, not an inode.
        top.extend(entry(
            ROOT_DIR,
            3,
            b"nested",
            DiskKey::new(SUB_ID, ItemType::ROOT_ITEM, u64::MAX),
            DirEntryType::Dir,
        ));
        top
    }

    /// The filesystem above, with `top` as the top-level tree's items.
    fn a_filesystem_with_a_subvolume_under(top: Vec<(DiskKey, Vec<u8>)>) -> Forge {
        let mut sub = vec![
            (
                DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            ),
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 6, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                inline_extent(b"inside"),
            ),
        ];
        sub.extend(entry(
            ROOT_DIR,
            2,
            b"within",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));

        let mut forge = Forge::new();
        forge.block(FS_TREE_AT, &fs_tree(FS_TREE_AT, objectid::FS_TREE, top));
        forge.block(SUB_TREE_AT, &fs_tree(SUB_TREE_AT, SUB_ID, sub));
        forge.root_leaf(&the_root_tree_of(vec![
            ref_of(b"nested"),
            backref_of(b"nested"),
        ]));
        forge
    }

    /// The root tree's records of the filesystem above: the two trees' items, and `links`, in
    /// key order.
    fn the_root_tree_of(links: Vec<(DiskKey, Vec<u8>)>) -> Vec<(DiskKey, Vec<u8>)> {
        let mut items = vec![
            (
                DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                root_item(FS_TREE_AT, 0, ROOT_DIR),
            ),
            (
                DiskKey::new(SUB_ID, ItemType::ROOT_ITEM, 0),
                root_item(SUB_TREE_AT, 0, ROOT_DIR),
            ),
        ];
        items.extend(links);
        items.sort_by_key(|(key, _)| *key);
        items
    }

    /// A record saying a subvolume is linked by the top-level root's entry `name`.
    fn link_record(name: &[u8]) -> Vec<u8> {
        let mut record = vec![0u8; 18];
        RootRef {
            dirid: ROOT_DIR,
            sequence: 3,
            name_len: name.len() as u16,
        }
        .write_to(&mut record);
        record.extend_from_slice(name);
        record
    }

    /// The nested subvolume's own record of the entry it is linked by.
    fn backref_of(name: &[u8]) -> (DiskKey, Vec<u8>) {
        (
            DiskKey::new(SUB_ID, ItemType::ROOT_BACKREF, objectid::FS_TREE),
            link_record(name),
        )
    }

    /// The record the top-level tree keeps of the nested subvolume's link.
    fn ref_of(name: &[u8]) -> (DiskKey, Vec<u8>) {
        (
            DiskKey::new(objectid::FS_TREE, ItemType::ROOT_REF, SUB_ID),
            link_record(name),
        )
    }

    fn open_leniently(forge: &Forge) -> Reader<crate::btrfs::forge::Sparse> {
        Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient read opens it")
    }

    /// What `reader` says it has gone on past, as text.
    fn passed<R: Read + Seek>(reader: &Reader<R>) -> Vec<String> {
        reader
            .passed_deviations()
            .findings()
            .iter()
            .map(|finding| finding.detail.clone())
            .collect()
    }

    fn paths_of<R: Read + Seek>(reader: &mut Reader<R>) -> Vec<String> {
        reader
            .walk()
            .expect("a walk")
            .into_iter()
            .map(|entry| String::from_utf8(entry.path).expect("the fixtures' names are text"))
            .collect()
    }

    #[test]
    fn a_subvolume_is_held_to_the_records_of_where_it_is_linked() {
        // A subvolume's files are read by way of the one entry its own record names. Where that
        // record leads nowhere, every entry naming the subvolume reads as the empty directory a
        // snapshot keeps, so a read that went on would hand back the filesystem without the
        // subvolume's files and say nothing: a strict open refuses, and a lenient one enters
        // the subvolume at the entry that names it.
        let whole = ["", "/above", "/nested", "/nested/within"];
        let no_entry = {
            let mut forge = a_filesystem_with_a_subvolume();
            let top = vec![(
                DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            )];
            forge.block(FS_TREE_AT, &fs_tree(FS_TREE_AT, objectid::FS_TREE, top));
            forge
        };
        let linked = |links| {
            let mut forge = a_filesystem_with_a_subvolume();
            forge.root_leaf(&the_root_tree_of(links));
            forge
        };
        for (what, forge, says, reads) in [
            (
                "a record naming another entry",
                linked(vec![ref_of(b"nested"), backref_of(b"other")]),
                "does not name it",
                &whole[..],
            ),
            (
                "no record of its own",
                linked(vec![ref_of(b"nested")]),
                "keeps no record",
                &whole[..],
            ),
            (
                "no record at all",
                linked(Vec::new()),
                "keeps no record",
                &whole[..],
            ),
            (
                "records that lead to an entry that is not there",
                no_entry,
                "does not name it",
                &whole[..1],
            ),
        ] {
            assert!(
                matches!(
                    Reader::open(forge.source()).err(),
                    Some(ReadError::BadSubvolume { tree: SUB_ID, fault }) if fault.contains(says)
                ),
                "{what}"
            );
            let mut reader = open_leniently(&forge);
            assert_eq!(paths_of(&mut reader), reads, "{what}");
            assert!(
                passed(&reader).iter().any(|said| said.contains(says)),
                "{what}: {:?}",
                passed(&reader)
            );
            let report = reader.scan();
            let found: Vec<&Anomaly> = report
                .anomalies()
                .iter()
                .filter(|a| a.detail.contains(says))
                .collect();
            assert_eq!(found.len(), 1, "{what}: {:?}", report.anomalies());
            assert_eq!(
                (found[0].severity, found[0].tree),
                (Severity::Structural, Some(SUB_ID)),
                "{what}"
            );
        }

        // The parent keeps the same record from its side, which no read goes through: the
        // subvolume's files are reached, and the two records contradict each other.
        for links in [
            vec![ref_of(b"other"), backref_of(b"nested")],
            vec![backref_of(b"nested")],
        ] {
            let forge = linked(links);
            assert!(matches!(
                Reader::open(forge.source()).err(),
                Some(ReadError::SubvolumeLinks { tree: SUB_ID })
            ));
            let mut reader = open_leniently(&forge);
            assert_eq!(paths_of(&mut reader), whole);
            let report = reader.scan();
            assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
            assert_eq!(report.anomalies()[0].severity, Severity::Integrity);
        }

        // And a record that leads nowhere beside one that holds is what the pinned checker
        // accepts: the one that holds is the link.
        let mut stray = backref_of(b"other");
        stray.0.offset = 999;
        let forge = linked(vec![ref_of(b"nested"), backref_of(b"nested"), stray]);
        let mut reader = open(&forge);
        assert_eq!(paths_of(&mut reader), whole);
        assert_eq!(reader.subvolumes()[1].name, b"nested");
        assert!(reader.scan().is_clean());
    }

    #[test]
    fn a_subvolume_is_held_to_both_copies_of_the_entry_it_is_linked_by() {
        // A walk and a listing reach the subvolume through the copy of its entry kept at the
        // entry's place in the directory, and a lookup through the copy found by the name's
        // hash. A link held through one of the two says nothing of a read that goes through
        // the other: where the other names something else, or does not read, the read would
        // find the subvolume linked nowhere and hand back an empty directory for it.
        let edited = |kind: ItemType, edit: fn(&mut Vec<u8>)| {
            let mut top = the_top_level_items();
            let (_, record) = top
                .iter_mut()
                .find(|(key, record)| key.kind == kind && record.ends_with(b"nested"))
                .expect("the entry the subvolume is linked by");
            edit(record);
            a_filesystem_with_a_subvolume_under(top)
        };
        // The copy a walk reads names a subvolume the filesystem does not have. The record of
        // where a location begins is its first eight bytes.
        let listed_elsewhere = edited(ItemType::DIR_INDEX, |record| {
            record[..8].copy_from_slice(&(SUB_ID + 1).to_le_bytes());
        });
        assert!(matches!(
            Reader::open(listed_elsewhere.source()).err(),
            Some(ReadError::BadSubvolume { tree: SUB_ID, fault })
                if fault.contains("does not name it")
        ));
        let mut reader = open_leniently(&listed_elsewhere);
        assert!(
            passed(&reader)
                .iter()
                .any(|said| said.contains("does not name it")),
            "{:?}",
            passed(&reader)
        );
        // The lookup's copy still names it, and a lenient read enters it there.
        let within = reader.lookup(b"/nested/within").expect("the file");
        assert_eq!(reader.read_data(&within).expect("its bytes"), b"inside");
        assert!(!reader.scan().is_clean());

        // The copy a lookup reads does not frame: its name runs past the item.
        let unframed = edited(ItemType::DIR_ITEM, |record| {
            record[27..29].copy_from_slice(&200u16.to_le_bytes());
        });
        assert!(matches!(
            Reader::open(unframed.source()).err(),
            Some(ReadError::Parse(_))
        ));
        let mut reader = open_leniently(&unframed);
        assert_eq!(
            paths_of(&mut reader),
            ["", "/above", "/nested", "/nested/within"]
        );
        assert!(!passed(&reader).is_empty());
        assert!(!reader.scan().is_clean());
    }

    #[test]
    fn subvolumes_linked_only_from_each_other_are_refused_strictly_and_named_leniently() {
        // Each is linked by an entry in the other's root directory, every record of the two
        // links agrees, and no entry of the top-level tree names either: nothing a path
        // reaches holds their files.
        const OTHER_ID: u64 = SUB_ID + 1;
        const OTHER_TREE_AT: u64 = FS_TREE_AT + 8 * NODE_SIZE as u64;
        let mut top = the_top_level_items();
        top.retain(|(_, record)| !record.ends_with(b"nested"));
        let mut forge = a_filesystem_with_a_subvolume_under(top);
        let linking = |name: &[u8], to: u64| {
            let mut tree = vec![(
                DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            )];
            tree.extend(entry(
                ROOT_DIR,
                3,
                name,
                DiskKey::new(to, ItemType::ROOT_ITEM, u64::MAX),
                DirEntryType::Dir,
            ));
            tree
        };
        forge.block(
            SUB_TREE_AT,
            &fs_tree(SUB_TREE_AT, SUB_ID, linking(b"other", OTHER_ID)),
        );
        forge.block(
            OTHER_TREE_AT,
            &fs_tree(OTHER_TREE_AT, OTHER_ID, linking(b"nested", SUB_ID)),
        );
        let mut roots = the_root_tree_of(vec![
            (
                DiskKey::new(SUB_ID, ItemType::ROOT_BACKREF, OTHER_ID),
                link_record(b"nested"),
            ),
            (
                DiskKey::new(OTHER_ID, ItemType::ROOT_REF, SUB_ID),
                link_record(b"nested"),
            ),
            (
                DiskKey::new(OTHER_ID, ItemType::ROOT_BACKREF, SUB_ID),
                link_record(b"other"),
            ),
            (
                DiskKey::new(SUB_ID, ItemType::ROOT_REF, OTHER_ID),
                link_record(b"other"),
            ),
            (
                DiskKey::new(OTHER_ID, ItemType::ROOT_ITEM, 0),
                root_item(OTHER_TREE_AT, 0, ROOT_DIR),
            ),
        ]);
        roots.sort_by_key(|(key, _)| *key);
        forge.root_leaf(&roots);

        let says = "no path from the top level reaches";
        assert!(matches!(
            Reader::open(forge.source()).err(),
            Some(ReadError::BadSubvolume { tree: SUB_ID, fault }) if fault.contains(says)
        ));
        let mut reader = open_leniently(&forge);
        assert_eq!(paths_of(&mut reader), ["", "/above"]);
        assert_eq!(passed(&reader).len(), 2, "{:?}", passed(&reader));
        let report = reader.scan();
        let named: Vec<Option<u64>> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains(says))
            .map(|a| a.tree)
            .collect();
        assert_eq!(named, [Some(SUB_ID), Some(OTHER_ID)]);
    }

    #[test]
    fn a_root_item_is_held_to_the_entry_linking_it_and_to_the_root_of_its_tree() {
        // Two of a subvolume's root item's own words, each of which a read goes by: the count
        // of entries linking it, which at zero says the subvolume is being deleted and its
        // tree is not to be read, and the directory a path into it continues at.
        let with_root_item = |edit: fn(&mut [u8])| {
            let mut forge = a_filesystem_with_a_subvolume();
            let mut sub = vec![
                (
                    DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_DIR | 0o755, 0, 1),
                ),
                (
                    DiskKey::new(257, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, 6, 1),
                ),
                (
                    DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                    inline_extent(b"inside"),
                ),
                (
                    DiskKey::new(258, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_DIR | 0o755, 0, 1),
                ),
            ];
            sub.extend(entry(
                ROOT_DIR,
                2,
                b"within",
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                DirEntryType::RegFile,
            ));
            sub.extend(entry(
                ROOT_DIR,
                3,
                b"d",
                DiskKey::new(258, ItemType::INODE_ITEM, 0),
                DirEntryType::Dir,
            ));
            forge.block(SUB_TREE_AT, &fs_tree(SUB_TREE_AT, SUB_ID, sub));
            let mut roots = the_root_tree_of(vec![ref_of(b"nested"), backref_of(b"nested")]);
            let (_, item) = roots
                .iter_mut()
                .find(|(key, _)| key.objectid == SUB_ID && key.kind == ItemType::ROOT_ITEM)
                .expect("the subvolume's root item");
            edit(item);
            forge.root_leaf(&roots);
            forge
        };
        let whole = ["", "/above", "/nested", "/nested/within", "/nested/d"];

        // No reference counted, and the entry its records name is there: linked, and counted
        // wrong, rather than being deleted.
        let unreferenced = with_root_item(|item| item[216..220].fill(0));
        assert!(matches!(
            Reader::open(unreferenced.source()).err(),
            Some(ReadError::SubvolumeLinks { tree: SUB_ID })
        ));
        let mut reader = open_leniently(&unreferenced);
        assert_eq!(paths_of(&mut reader), whole);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        assert_eq!(reader.scan().anomalies()[0].severity, Severity::Integrity);

        // A root directory that is a directory of the tree and not its root.
        let opened_inside =
            with_root_item(|item| item[168..176].copy_from_slice(&258u64.to_le_bytes()));
        let says = "another directory as the root of its tree";
        assert!(matches!(
            Reader::open(opened_inside.source()).err(),
            Some(ReadError::BadSubvolume { tree: SUB_ID, fault }) if fault.contains(says)
        ));
        let mut reader = open_leniently(&opened_inside);
        assert_eq!(paths_of(&mut reader), whole);
        assert_eq!(reader.subvolumes()[1].root_dir, ROOT_DIR);
        assert!(passed(&reader).iter().any(|said| said.contains(says)));
        assert!(!reader.scan().is_clean());
    }

    #[test]
    fn a_subvolume_with_no_root_directory_is_refused_strictly_and_reads_as_empty_leniently() {
        // The tree is there and holds no directory for a path into it to continue at: no inode
        // of the number the root item records, and one that is a file.
        for (what, root, says) in [
            ("an empty tree", Vec::new(), "holds no root directory"),
            (
                "a root that is a file",
                vec![(
                    DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, 0, 1),
                )],
                "another kind of file",
            ),
        ] {
            let mut forge = a_filesystem_with_a_subvolume();
            forge.block(SUB_TREE_AT, &fs_tree(SUB_TREE_AT, SUB_ID, root));
            assert!(
                matches!(
                    Reader::open(forge.source()).err(),
                    Some(ReadError::BadSubvolume { tree: SUB_ID, fault }) if fault.contains(says)
                ),
                "{what}"
            );
            let mut reader = open_leniently(&forge);
            assert_eq!(paths_of(&mut reader), ["", "/above", "/nested"], "{what}");
            assert!(reader.lookup(b"/nested").expect("the directory").is_dir());
            assert_eq!(passed(&reader).len(), 1, "{what}: {:?}", passed(&reader));
            let report = reader.scan();
            assert_eq!(
                report.anomalies().len(),
                1,
                "{what}: {:?}",
                report.anomalies()
            );
            assert!(report.anomalies()[0].detail.contains(says), "{what}");
        }

        // The top-level tree is held to the same, and where it has no root directory there is
        // nowhere for any path to begin.
        let mut forge = Forge::populated();
        forge.block(
            FS_TREE_AT,
            &fs_tree(FS_TREE_AT, objectid::FS_TREE, Vec::new()),
        );
        assert!(matches!(
            Reader::open(forge.source()).err(),
            Some(ReadError::BadSubvolume {
                tree: objectid::FS_TREE,
                ..
            })
        ));
        let mut reader = open_leniently(&forge);
        assert!(matches!(reader.walk(), Err(ReadError::MissingInode { .. })));
        assert!(!reader.scan().is_clean());
    }

    #[test]
    fn an_entry_and_the_inode_it_names_are_held_to_one_file_type() {
        // The entry says a directory and the inode says a file, so the name's contents are
        // missing from whichever of the two a read follows. A walk, a listing and a lookup all
        // go through the inode, and each holds it to what the entry records.
        let mut items = vec![(
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            inode_item(MODE_REG | 0o644, 0, 1),
        )];
        items.extend(root_entry(2, b"sub", 257, DirEntryType::Dir));
        let forge = a_filesystem_holding(items);
        let mut strict = open(&forge);
        let root = strict.root().expect("the root");
        let is_the_refusal =
            |err: &ReadError| matches!(err, ReadError::EntryType { name, .. } if name == b"sub");
        assert!(strict.walk().is_err_and(|e| is_the_refusal(&e)));
        assert!(strict.lookup(b"/sub").is_err_and(|e| is_the_refusal(&e)));
        assert!(FsTree::list(&mut strict, &root).is_err());

        let mut reader = open_leniently(&forge);
        assert!(reader.lookup(b"/sub").expect("the inode").is_file());
        assert_eq!(paths_of(&mut reader), ["", "/sub"]);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        assert_eq!(
            reader.passed_deviations().findings()[0].severity,
            Severity::Integrity
        );

        // An entry that records no type says nothing to disagree with.
        let mut items = vec![(
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            inode_item(MODE_REG | 0o644, 0, 1),
        )];
        items.extend(root_entry(2, b"file", 257, DirEntryType::Unknown));
        open(&a_filesystem_holding(items)).walk().expect("it reads");
    }

    #[test]
    fn an_entry_naming_a_subvolume_is_held_to_recording_a_directory() {
        // A file's entry, in both copies, comes to name a subvolume by the file's own number:
        // what a read reaches there is the empty directory a snapshot keeps, and the file is
        // gone. The entry still records a regular file, which is what holds it, and the file
        // still records the name the entry was, which is what a scan holds it by.
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 0, 1),
            ),
            (
                DiskKey::new(257, ItemType::INODE_REF, ROOT_DIR),
                inode_ref(2, b"file"),
            ),
            (
                DiskKey::new(258, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 0, 1),
            ),
            (
                DiskKey::new(258, ItemType::INODE_REF, ROOT_DIR),
                inode_ref(3, b"kept"),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"file",
            DiskKey::new(257, ItemType::ROOT_ITEM, u64::MAX),
            DirEntryType::RegFile,
        ));
        items.extend(root_entry(3, b"kept", 258, DirEntryType::RegFile));
        let forge = a_filesystem_holding(items);
        let is_the_refusal = |err: &ReadError| match err {
            ReadError::EntryType { name, inode, .. } => name == b"file" && *inode == 257,
            _ => false,
        };
        let mut strict = open(&forge);
        assert!(strict.walk().is_err_and(|e| is_the_refusal(&e)));
        assert!(strict.lookup(b"/file").is_err_and(|e| is_the_refusal(&e)));

        let mut reader = open_leniently(&forge);
        assert_eq!(paths_of(&mut reader), ["", "/file", "/kept"]);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        let report = reader.scan();
        let named: Vec<&str> = report
            .anomalies()
            .iter()
            .map(|a| a.detail.as_str())
            .collect();
        assert_eq!(named.len(), 2, "{named:?}");
        assert!(
            named
                .iter()
                .any(|said| said.contains("records one file type"))
        );
        assert!(
            named
                .iter()
                .any(|said| said.contains("inode 257 records the name file"))
        );

        // An entry naming a subvolume that records a directory, or no type, is what one is.
        for kind in [DirEntryType::Dir, DirEntryType::Unknown] {
            let forge = a_filesystem_holding(entry(
                ROOT_DIR,
                2,
                b"gone",
                DiskKey::new(300, ItemType::ROOT_ITEM, u64::MAX),
                kind,
            ));
            let mut reader = open(&forge);
            assert_eq!(paths_of(&mut reader), ["", "/gone"], "{kind:?}");
            assert!(reader.scan().is_clean(), "{kind:?}");
        }
    }

    #[test]
    fn a_lenient_walk_passes_over_a_name_that_leads_to_nothing_and_reads_the_rest() {
        // Three names that lead nowhere a strict read follows: an inode the tree does not hold,
        // a location that is no inode and no subvolume, and an inode that is no kind of file;
        // and an entry naming one of the filesystem's own trees, which is the empty directory.
        // Each is refused strictly and passed over leniently, with the file beyond them read.
        let reaching = |entries: Vec<(DiskKey, Vec<u8>)>| {
            let mut items = vec![
                (
                    DiskKey::new(257, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, 3, 1),
                ),
                (
                    DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                    inline_extent(b"end"),
                ),
                (
                    DiskKey::new(258, ItemType::INODE_ITEM, 0),
                    inode_item(0o644, 0, 1),
                ),
            ];
            items.extend(entries);
            items.extend(root_entry(9, b"last", 257, DirEntryType::RegFile));
            a_filesystem_holding(items)
        };
        let at = |kind: ItemType, id: u64, says: DirEntryType| {
            entry(ROOT_DIR, 2, b"odd", DiskKey::new(id, kind, 0), says)
        };
        for (what, entries, says, seen) in [
            (
                "a missing inode",
                at(ItemType::INODE_ITEM, 9999, DirEntryType::RegFile),
                "holds no inode 9999",
                false,
            ),
            (
                "a location that names neither",
                at(ItemType::EXTENT_DATA, 257, DirEntryType::RegFile),
                "neither an inode nor a subvolume",
                false,
            ),
            (
                "an inode of no file type",
                at(ItemType::INODE_ITEM, 258, DirEntryType::RegFile),
                "names no file type",
                false,
            ),
            (
                "a tree that is not a subvolume's",
                at(ItemType::ROOT_ITEM, objectid::CSUM_TREE, DirEntryType::Dir),
                "not a subvolume's",
                true,
            ),
        ] {
            let forge = reaching(entries);
            let refused = read_strictly(&forge).expect_err(what);
            assert!(refused.to_string().contains(says), "{what}: {refused}");
            let mut reader = open_leniently(&forge);
            let mut names = Vec::new();
            FsTree::walk_tree::<TreeError, _>(&mut reader, |_, entry| {
                names.push(entry.path);
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{what}: {e}"));
            let mut expected = vec![b"".to_vec(), b"/last".to_vec()];
            if seen {
                expected.insert(1, b"/odd".to_vec());
            }
            assert_eq!(names, expected, "{what}");
            assert_eq!(passed(&reader).len(), 1, "{what}: {:?}", passed(&reader));
            assert!(passed(&reader)[0].contains(says), "{what}");
            // A name left out is named by its path, which nothing a sink is handed carries.
            assert_eq!(
                passed(&reader)[0].starts_with("/odd: "),
                !seen,
                "{what}: {:?}",
                passed(&reader)
            );
            let root = reader.root().expect("the root");
            let listed = FsTree::list(&mut reader, &root).expect("a listing");
            assert_eq!(listed.len(), expected.len() - 1, "{what}");
            assert!(!reader.scan().is_clean(), "{what}");
        }
    }

    #[test]
    fn a_lookup_of_a_name_found_twice_answers_as_the_listing_does() {
        // Two entries under one name, in the hashed copy a lookup goes through and in the
        // listing. The hashed copy holds the file first and the listing the link first, so a
        // lookup that took whichever its record holds first would reach another entry than a
        // walk yields.
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 3, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                inline_extent(b"one"),
            ),
            (
                DiskKey::new(258, ItemType::INODE_ITEM, 0),
                inode_item(MODE_LNK | 0o777, 3, 1),
            ),
            (
                DiskKey::new(258, ItemType::EXTENT_DATA, 0),
                inline_extent(b"two"),
            ),
        ];
        let first = root_entry(2, b"twice", 258, DirEntryType::Symlink);
        let second = root_entry(3, b"twice", 257, DirEntryType::RegFile);
        let hashed = |pair: &[(DiskKey, Vec<u8>)]| {
            pair.iter()
                .find(|(key, _)| key.kind == ItemType::DIR_ITEM)
                .cloned()
                .expect("the copy a lookup finds")
        };
        let (key, mut both) = hashed(&second);
        both.extend_from_slice(&hashed(&first).1);
        items.push((key, both));
        for pair in [first, second] {
            items.extend(
                pair.into_iter()
                    .filter(|(key, _)| key.kind == ItemType::DIR_INDEX),
            );
        }
        let forge = a_filesystem_holding(items);

        let mut strict = open(&forge);
        for refused in [
            strict.lookup(b"/twice").err(),
            strict.lookup_no_follow(b"/twice").err(),
        ] {
            assert!(matches!(
                refused,
                Some(ReadError::RepeatedName { tree: objectid::FS_TREE, directory: ROOT_DIR, ref name })
                    if name == b"twice"
            ));
        }
        let mut reader = open_leniently(&forge);
        let walked = reader.walk().expect("a lenient walk");
        assert_eq!(walked.len(), 2, "the name once: {walked:?}");
        let found = reader.lookup_no_follow(b"/twice").expect("the name");
        assert_eq!(found, walked[1].node);
        assert!(found.is_symlink());
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
    }

    #[test]
    fn data_a_first_copy_lost_is_read_from_the_second_leniently() {
        use crate::btrfs::ondisk::BlockGroupFlags;
        use crate::source::{Metadata, TreeBuilder};

        // Three sectors of a file in a mirrored data block group, with the middle one damaged
        // in the first copy. The checksum tree says which copy of it holds.
        let time = Timestamp::from_secs(1_700_000_000);
        let bytes: Vec<u8> = (0..3 * 4096u32).map(|i| (i % 249) as u8).collect();
        let mut options = crate::btrfs::FormatOptions::new([0x11; 16], time);
        options.plan.data_profile = crate::btrfs::Profile::Dup;
        let tree = TreeBuilder::new().file("/f", bytes.clone(), Metadata::new(0o644, time));
        let healthy = crate::btrfs::format(tree, 256 << 20, options)
            .expect("a formattable tree")
            .into_bytes();
        let copies: Vec<usize> = {
            let mut reader = Reader::open(std::io::Cursor::new(&healthy[..])).expect("healthy");
            let chunk = reader
                .volume()
                .chunk_map()
                .chunks()
                .iter()
                .find(|chunk| chunk.flags.contains(BlockGroupFlags::DATA))
                .expect("a data chunk")
                .clone();
            let node = reader.lookup(b"/f").expect("the file");
            let records = reader
                .extent_records(&node, 0, u64::MAX)
                .expect("its extent");
            assert_eq!(records.len(), 1, "one extent");
            let within = records[0].item.disk_bytenr - chunk.logical;
            chunk
                .copies
                .iter()
                .map(|at| (at + within) as usize)
                .collect()
        };
        assert_eq!(copies.len(), 2, "the data is mirrored");
        for &copy in &copies {
            assert_eq!(
                healthy[copy..][..bytes.len()],
                bytes[..],
                "both copies hold it"
            );
        }
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);

        let mut first = healthy.clone();
        first[copies[0] + 4096 + 9] ^= 0xff;
        let mut strict = Reader::open(std::io::Cursor::new(first.clone())).expect("it opens");
        let node = strict.lookup(b"/f").expect("the file");
        assert!(matches!(
            strict.read_data(&node),
            Err(ReadError::DataChecksum { .. })
        ));
        let mut reader =
            Reader::open_with(std::io::Cursor::new(first.clone()), &lenient).expect("it opens");
        let node = reader.lookup(b"/f").expect("the file");
        assert_eq!(reader.read_data(&node).expect("a lenient read"), bytes);
        assert_eq!(
            reader.unverified_data().count(),
            0,
            "every byte is vouched for"
        );
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        assert!(passed(&reader)[0].contains("read through copy 1"));

        // Damaged in both, the first copy's bytes are what is handed out, and the sector is one
        // nothing vouches for.
        let mut both = first;
        both[copies[1] + 4096 + 11] ^= 0xff;
        let mut reader = Reader::open_with(std::io::Cursor::new(both), &lenient).expect("it opens");
        let node = reader.lookup(b"/f").expect("the file");
        let mut expected = bytes.clone();
        expected[4096 + 9] ^= 0xff;
        assert_eq!(reader.read_data(&node).expect("a lenient read"), expected);
        assert_eq!(reader.unverified_data().count(), 1);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));

        // And a first copy the source ends before is passed over the same way: the checksums
        // hold the second, which is what there is.
        let without_the_first = || Without {
            bytes: std::io::Cursor::new(healthy.clone()),
            gone: copies[0] as u64..(copies[0] + bytes.len()) as u64,
        };
        let mut strict = Reader::open(without_the_first()).expect("it opens");
        let node = strict.lookup(b"/f").expect("the file");
        assert!(matches!(
            strict.read_data(&node),
            Err(ReadError::SourceEnds { .. })
        ));
        let mut reader = Reader::open_with(without_the_first(), &lenient).expect("it opens");
        let node = reader.lookup(b"/f").expect("the file");
        assert_eq!(reader.read_data(&node).expect("a lenient read"), bytes);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        assert!(passed(&reader)[0].contains("the source ends before"));
    }

    /// An image whose bytes over `gone` are past the end of it: a read beginning there finds
    /// the source ended.
    struct Without {
        bytes: std::io::Cursor<Vec<u8>>,
        gone: std::ops::Range<u64>,
    }

    impl Read for Without {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.gone.contains(&self.bytes.position()) {
                return Ok(0);
            }
            self.bytes.read(buf)
        }
    }

    impl Seek for Without {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.bytes.seek(pos)
        }
    }

    #[test]
    fn a_read_past_damaged_data_is_counted_each_time_however_full_the_account_is() {
        // What says that a read went past something is the count of meetings, and a reader
        // above this one names an entry by it moving. So it moves for every read that goes on
        // past damage: one whose account holds all it keeps, and a second read of one file.
        let covering = vec![DATA_BYTE; 2 * 4096];
        let mut decayed = covering.clone();
        decayed[4096 + 7] ^= 1;
        let items = a_file(
            b"data",
            MODE_REG | 0o644,
            covering.len() as u64,
            addressed_extent(
                ExtentKind::Regular,
                DATA_AT,
                covering.len() as u64,
                0,
                covering.len() as u64,
            ),
        );
        let forge = a_checksummed_filesystem_holding(items, &decayed, &covering);
        let mut reader = open_leniently(&forge);
        for at in 0..=PassedDeviations::MAX {
            reader.volume.note(&Anomaly {
                category: Category::Item,
                severity: Severity::Integrity,
                tree: None,
                logical: None,
                detail: format!("deviation {at}"),
            });
        }
        assert!(reader.passed_deviations().has_more());
        let node = reader.lookup(b"/data").expect("the file");
        for read in 0..2 {
            let before = reader.passed_deviations().met();
            assert_eq!(reader.read_data(&node).expect("a lenient read"), decayed);
            assert!(reader.passed_deviations().met() > before, "read {read}");
        }
    }

    #[test]
    fn a_file_is_named_once_however_many_of_its_sectors_are_damaged() {
        // Every sector of one file is damaged. The account of deviations is bounded, so a file
        // that took an entry of it for each would leave no room for the next damaged file: it
        // takes one, and each sector is in the record kept of them.
        let sectors = 40;
        let covering = vec![DATA_BYTE; sectors * 4096];
        let mut decayed = covering.clone();
        for sector in decayed.chunks_mut(4096) {
            sector[7] ^= 1;
        }
        let items = a_file(
            b"data",
            MODE_REG | 0o644,
            covering.len() as u64,
            addressed_extent(
                ExtentKind::Regular,
                DATA_AT,
                covering.len() as u64,
                0,
                covering.len() as u64,
            ),
        );
        let forge = a_checksummed_filesystem_holding(items, &decayed, &covering);
        let mut reader = open_leniently(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        assert_eq!(reader.read_data(&node).expect("a lenient read"), decayed);
        assert_eq!(reader.unverified_data().count(), sectors);
        assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
        assert!(passed(&reader)[0].contains("inode 257"));
        assert!(!reader.passed_deviations().has_more());
    }

    fn open(forge: &Forge) -> Reader<crate::btrfs::forge::Sparse> {
        Reader::open(forge.source()).expect("a forged filesystem opens")
    }

    #[test]
    fn a_filesystem_opens_at_the_root_of_its_top_level_subvolume() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        assert_eq!(reader.subvolumes().len(), 1);
        assert_eq!(reader.top_level().id, objectid::FS_TREE);
        assert_eq!(reader.default_subvolume(), objectid::FS_TREE);
        let root = reader.root().expect("the root directory");
        assert_eq!(root.inode, ROOT_DIR);
        assert!(root.is_dir());
        assert_eq!(root.item.mode & 0o7777, 0o755);
        // The four times a btrfs inode carries, all of them read rather than derived.
        assert_eq!(root.item.mtime, TIME);
        assert_eq!(root.item.otime, TIME);
        // What the shared surface reports is the permission bits alone: the kind is the
        // walk's to say, and a writer handed the metadata refuses a mode carrying both.
        let meta = FsTree::stat(&mut reader, &root, &Synthesis::default())
            .expect("stats")
            .meta;
        assert_eq!(meta.mode, 0o755);
        assert_eq!(meta, root.metadata(), "the one projection");
        assert_eq!(meta.btime, Some(TIME), "otime is the birth time");
    }

    #[test]
    fn a_mode_wider_than_a_hosts_narrows_to_its_permission_bits() {
        // The field is thirty-two bits and a host's is sixteen, so what crosses is the low
        // twelve. A cast without the mask would carry the file-type bits into a permission
        // value and give a directory the set-user-id bit. And the high half is not permission
        // bits either: every filesystem in circulation carries zero there, and a reader that
        // trusted that rather than masking would hand a sink a mode out of an image that had
        // not.
        let forge = Forge::populated();
        let mut node = open(&forge).root().expect("the root directory");
        for (mode, bits) in [
            (0o040_755, 0o755),
            (0o100_644, 0o644),
            (0o120_777, 0o777),
            (0xFFFF_0000 | 0o644, 0o644),
        ] {
            node.item.mode = mode;
            assert_eq!(node.metadata().mode, bits, "{mode:#o}");
        }
    }

    #[test]
    fn a_directory_lists_its_entries_in_the_order_it_stores_them() {
        // The order is the indexed copy's, which is creation order — not the hashed copy's,
        // which is an order nothing about the filesystem chose.
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let root = reader.root().expect("the root");
        let names: Vec<Vec<u8>> = reader
            .read_dir(&root)
            .expect("the root lists")
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(
            names,
            vec![
                b"hello.txt".to_vec(),
                b"big".to_vec(),
                b"link".to_vec(),
                b"sub".to_vec()
            ]
        );
        // And a directory holds no `.` or `..` entry, so what comes back is its contents.
        assert!(!names.iter().any(|name| name == b"." || name == b".."));
    }

    #[test]
    fn a_name_is_found_through_the_hash_it_is_keyed_by() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert!(node.is_file());
        assert_eq!(node.item.size, 6);
        // A path more than one component deep crosses a directory at each step.
        let inner = reader.lookup(b"/sub/inner").expect("the nested file");
        assert_eq!(reader.read_data(&inner).expect("its bytes"), b"in\n");
        // A name that is not there is not an error about the tree.
        assert!(matches!(
            reader.lookup(b"/missing"),
            Err(ReadError::NotFound { .. })
        ));
        // And a name looked up inside something that is not a directory says so.
        assert!(matches!(
            reader.lookup(b"/hello.txt/deeper"),
            Err(ReadError::NotADirectory { .. })
        ));
    }

    #[test]
    fn a_small_file_is_read_out_of_the_record_that_holds_it() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert_eq!(reader.read_data(&node).expect("its bytes"), b"hello\n");
        // And read from the middle, which is what the covering-record search is for: the
        // record is keyed at zero and the position asked for is not.
        let mut buf = [0u8; 3];
        assert_eq!(
            reader
                .read_into(&node, 2, &mut buf)
                .expect("a partial read"),
            3
        );
        assert_eq!(&buf, b"llo");
        // Past the end is no bytes rather than a failure.
        assert_eq!(
            reader.read_into(&node, 6, &mut buf).expect("past the end"),
            0
        );
    }

    #[test]
    fn a_large_file_is_read_through_the_extent_that_addresses_it() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let node = reader.lookup(b"/big").expect("the file");
        let bytes = reader.read_data(&node).expect("its bytes");
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.iter().all(|&b| b == 0xab));
        // Streamed to a destination it is the same bytes, which is what says the two paths
        // through the extents agree.
        let mut streamed = Vec::new();
        assert_eq!(
            reader
                .read_data_to(&node, &mut streamed)
                .expect("streaming it"),
            4096
        );
        assert_eq!(streamed, bytes);
    }

    #[test]
    fn a_symbolic_link_hands_back_the_target_it_records() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let link = reader.lookup_no_follow(b"/link").expect("the link");
        assert!(link.is_symlink());
        assert_eq!(reader.link_target(&link).expect("its target"), b"hello.txt");
        // The target is reproduced as it stands: reading one is not resolving one.
        let file = reader.lookup_no_follow(b"/hello.txt").expect("the file");
        assert_ne!(link.inode, file.inode);
        // And a node that is not a link has no target rather than an empty one.
        assert!(matches!(
            reader.link_target(&file),
            Err(ReadError::NotASymlink { .. })
        ));
    }

    /// A symbolic link numbered `inode`, entered in `dir` at `index` under `name`, pointing at
    /// `target`.
    fn a_link(
        dir: u64,
        inode: u64,
        index: u64,
        name: &[u8],
        target: &[u8],
    ) -> Vec<(DiskKey, Vec<u8>)> {
        let mut items = vec![
            (
                DiskKey::new(inode, ItemType::INODE_ITEM, 0),
                inode_item(MODE_LNK | 0o777, target.len() as u64, 1),
            ),
            (
                DiskKey::new(inode, ItemType::EXTENT_DATA, 0),
                inline_extent(target),
            ),
        ];
        items.extend(entry(
            dir,
            index,
            name,
            DiskKey::new(inode, ItemType::INODE_ITEM, 0),
            DirEntryType::Symlink,
        ));
        items
    }

    #[test]
    fn a_path_continues_through_a_link_naming_a_directory() {
        // The shape every current distribution's root filesystem has: `/bin`, `/lib`, and
        // `/sbin` are links to directories under `/usr`, so a resolver that stopped at a link
        // would find nothing under any of them and report the tree as missing most of itself.
        let mut items = vec![
            (
                DiskKey::new(260, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            ),
            (
                DiskKey::new(261, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 3, 1),
            ),
            (
                DiskKey::new(261, ItemType::EXTENT_DATA, 0),
                inline_extent(b"in\n"),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"sub",
            DiskKey::new(260, ItemType::INODE_ITEM, 0),
            DirEntryType::Dir,
        ));
        items.extend(entry(
            260,
            2,
            b"inner",
            DiskKey::new(261, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        items.extend(a_link(ROOT_DIR, 259, 3, b"to-sub", b"sub"));
        let forge = a_filesystem_holding(items);
        let mut reader = open(&forge);

        let through = reader
            .lookup(b"/to-sub/inner")
            .expect("a path continuing through a link to a directory");
        let direct = reader
            .lookup(b"/sub/inner")
            .expect("the same file directly");
        assert_eq!((through.tree, through.inode), (direct.tree, direct.inode));
        assert_eq!(reader.read_data(&through).expect("its bytes"), b"in\n");

        // And a link in a component that is not the last is expanded whichever lookup asks,
        // because a path cannot continue through a link without going where it points.
        let stopped = reader
            .lookup_no_follow(b"/to-sub/inner")
            .expect("the same, not following the last component");
        assert_eq!((stopped.tree, stopped.inode), (direct.tree, direct.inode));
    }

    #[test]
    fn a_target_beginning_at_the_root_restarts_there() {
        let mut items = vec![
            (
                DiskKey::new(260, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            ),
            (
                DiskKey::new(261, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 3, 1),
            ),
            (
                DiskKey::new(261, ItemType::EXTENT_DATA, 0),
                inline_extent(b"at\n"),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"sub",
            DiskKey::new(260, ItemType::INODE_ITEM, 0),
            DirEntryType::Dir,
        ));
        items.extend(entry(
            ROOT_DIR,
            3,
            b"top.txt",
            DiskKey::new(261, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        // A link two directories down whose target begins at the root. Resolved against the
        // directory holding it, it would name nothing; resolved against the root, it names the
        // file. The two readings differ on every absolute link in a real tree.
        items.extend(a_link(260, 259, 2, b"up", b"/top.txt"));
        // And the relative form of the same reach, which is the shape a distribution's
        // `/usr/lib64` has: the target ascends out of the directory holding the link and comes
        // back down. It names the same file by a route that never mentions the root.
        items.extend(a_link(260, 262, 3, b"over", b"../top.txt"));
        let forge = a_filesystem_holding(items);
        let mut reader = open(&forge);

        let found = reader
            .lookup(b"/sub/up")
            .expect("resolving the absolute target");
        assert_eq!(reader.read_data(&found).expect("its bytes"), b"at\n");

        let ascended = reader
            .lookup(b"/sub/over")
            .expect("resolving the ascending relative target");
        assert_eq!((ascended.tree, ascended.inode), (found.tree, found.inode));
    }

    #[test]
    fn a_chain_of_links_that_does_not_end_is_refused() {
        // Two links naming each other. A resolver with no budget follows this until something
        // else stops it, which on an image this crate did not write is the caller's patience.
        let mut items = a_link(ROOT_DIR, 259, 2, b"a", b"b");
        items.extend(a_link(ROOT_DIR, 260, 3, b"b", b"a"));
        let forge = a_filesystem_holding(items);
        let mut reader = open(&forge);

        assert!(matches!(
            reader.lookup(b"/a"),
            Err(ReadError::SymlinkLoop { .. })
        ));
        // Not following the last component reaches the link itself, which is not a loop: the
        // budget is spent by expanding links, and this expands none.
        let stopped = reader.lookup_no_follow(b"/a").expect("the link itself");
        assert!(stopped.is_symlink());
    }

    #[test]
    fn a_lookup_follows_a_link_and_a_no_follow_lookup_stops_at_it() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        // The same path, resolved the two ways, reaches two different inodes — which is the
        // whole of the difference between the pair and the reason both exist. A caller
        // extracting a tree wants the link; a caller reading a file wants what it points at.
        let followed = reader.lookup(b"/link").expect("resolving through the link");
        let stopped = reader.lookup_no_follow(b"/link").expect("stopping at it");
        let target = reader.lookup(b"/hello.txt").expect("the file it names");
        assert_eq!((followed.tree, followed.inode), (target.tree, target.inode));
        assert!(stopped.is_symlink());
        assert_ne!(stopped.inode, followed.inode);
    }

    #[test]
    fn a_nodes_extended_attributes_come_back_in_the_boundary_form() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert_eq!(
            reader.xattrs(&node).expect("its attributes"),
            vec![Xattr {
                name: b"user.note".to_vec(),
                value: b"a value".to_vec(),
            }]
        );
        // A node with none has none, rather than the previous node's.
        let root = reader.root().expect("the root");
        assert!(reader.xattrs(&root).expect("no attributes").is_empty());
    }

    #[test]
    fn an_attribute_that_does_not_frame_is_refused_strictly_and_read_past_leniently() {
        // Two records of one file's attributes, the first holding a name that runs past the
        // record. A strict read refuses the file's attributes; a lenient one keeps the fault and
        // the attribute that frames, so one damaged attribute stops neither a stat nor a walk.
        let mut broken = crate::btrfs::forge::xattr_item(b"user.broken", b"lost");
        broken[27..29].copy_from_slice(&200u16.to_le_bytes());
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 0, 1),
            ),
            (DiskKey::new(257, ItemType::XATTR_ITEM, 1), broken),
            (
                DiskKey::new(257, ItemType::XATTR_ITEM, 2),
                crate::btrfs::forge::xattr_item(b"user.kept", b"held"),
            ),
        ];
        items.extend(root_entry(2, b"file", 257, DirEntryType::RegFile));
        let forge = a_filesystem_holding(items);
        let mut strict = open(&forge);
        let file = strict.lookup(b"/file").expect("the file");
        assert!(matches!(
            strict.xattrs(&file),
            Err(ReadError::BadXattr { inode: 257, .. })
        ));
        let mut lenient = open_leniently(&forge);
        let attributes = FsTree::stat(&mut lenient, &file, &Synthesis::default())
            .expect("a lenient stat")
            .xattrs;
        assert_eq!(
            attributes,
            vec![Xattr {
                name: b"user.kept".to_vec(),
                value: b"held".to_vec(),
            }]
        );
        assert_eq!(passed(&lenient).len(), 1, "{:?}", passed(&lenient));
    }

    #[test]
    fn a_listing_record_that_does_not_frame_is_refused_strictly_and_read_past_leniently() {
        // Two files, the first listed by a record whose name runs past it. A strict walk refuses
        // the directory; a lenient one keeps the fault and goes on to the entry that frames.
        let file = |inode: u64| {
            (
                DiskKey::new(inode, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 0, 1),
            )
        };
        let mut items = vec![file(257), file(258)];
        for (key, mut record) in root_entry(2, b"a", 257, DirEntryType::RegFile) {
            if key.kind == ItemType::DIR_INDEX {
                record[27..29].copy_from_slice(&200u16.to_le_bytes());
            }
            items.push((key, record));
        }
        items.extend(root_entry(3, b"b", 258, DirEntryType::RegFile));
        let forge = a_filesystem_holding(items);
        assert!(matches!(open(&forge).walk(), Err(ReadError::Parse(_))));
        let mut lenient = open_leniently(&forge);
        let paths: Vec<Vec<u8>> = lenient
            .walk()
            .expect("a lenient walk")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(paths, vec![Vec::new(), b"/b".to_vec()]);
        // The record itself, and the entry its name's own copy still says is there.
        assert_eq!(
            passed(&lenient)[1..],
            [
                "the entry a of directory inode 256 of subvolume 5 is found by its name, and is \
              not listed"
            ],
            "{:?}",
            passed(&lenient)
        );
    }

    #[test]
    fn a_walk_yields_the_root_first_and_then_every_name_below_it() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let paths: Vec<Vec<u8>> = reader
            .walk()
            .expect("a walk")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(
            paths,
            vec![
                Vec::new(),
                b"/hello.txt".to_vec(),
                b"/big".to_vec(),
                b"/link".to_vec(),
                b"/sub".to_vec(),
                b"/sub/inner".to_vec(),
            ],
            "a parent comes before its children, in the order its directory stores them"
        );
    }

    #[test]
    fn a_subvolume_is_crossed_into_as_though_it_were_a_directory() {
        // The seam that makes this family different from the other three: an entry names a
        // tree rather than an inode, and a path across it is one path.
        let forge = a_filesystem_with_a_subvolume();
        let mut reader = open(&forge);
        assert_eq!(reader.subvolumes().len(), 2);
        let nested = &reader.subvolumes()[1];
        assert_eq!(nested.id, SUB_ID);
        assert_eq!(nested.name, b"nested");
        assert_eq!(nested.parent, Some(objectid::FS_TREE));
        assert_eq!(nested.parent_dir, ROOT_DIR);

        let node = reader.lookup(b"/nested/within").expect("the nested file");
        assert_eq!(node.tree, SUB_ID, "the node is in the subvolume's own tree");
        assert_eq!(reader.read_data(&node).expect("its bytes"), b"inside");

        let paths: Vec<Vec<u8>> = reader
            .walk()
            .expect("a walk")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(
            paths,
            vec![
                Vec::new(),
                b"/above".to_vec(),
                b"/nested".to_vec(),
                b"/nested/within".to_vec(),
            ]
        );
    }

    #[test]
    fn a_subvolume_being_deleted_is_no_subvolume_of_the_filesystem() {
        // No reference holds its root, or a drop of its tree has begun: either way its tree is
        // being freed, and after an unclean unmount part of it may be gone. It is left out of
        // what the filesystem holds rather than walked as a live tree.
        for (what, at, value) in [("no reference", 216usize, 0u8), ("a drop begun", 220, 1)] {
            let mut forge = Forge::new();
            forge.block(
                FS_TREE_AT,
                &fs_tree(
                    FS_TREE_AT,
                    objectid::FS_TREE,
                    vec![(
                        DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                        inode_item(MODE_DIR | 0o755, 0, 1),
                    )],
                ),
            );
            forge.block(
                SUB_TREE_AT,
                &fs_tree(
                    SUB_TREE_AT,
                    SUB_ID,
                    vec![(
                        DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                        inode_item(MODE_DIR | 0o755, 0, 1),
                    )],
                ),
            );
            let mut dying = root_item(SUB_TREE_AT, 0, ROOT_DIR);
            dying[at..at + 4].fill(0);
            dying[at] = value;
            forge.root_leaf(&[
                (
                    DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                    root_item(FS_TREE_AT, 0, ROOT_DIR),
                ),
                (DiskKey::new(SUB_ID, ItemType::ROOT_ITEM, 0), dying),
            ]);
            // Its tree is being freed, and here the block it names no longer verifies: what
            // a subvolume part-way through deletion looks like once its blocks are reused.
            forge.break_checksum(SUB_TREE_AT);
            let mut reader = open(&forge);
            assert_eq!(reader.subvolumes().len(), 1, "{what}");
            // The scan leaves the tree a read leaves, and says which it left.
            let report = reader.scan();
            assert_eq!(
                report.anomalies().len(),
                1,
                "{what}: {:?}",
                report.anomalies()
            );
            assert_eq!(report.anomalies()[0].severity, Severity::Cosmetic);
            assert_eq!(report.anomalies()[0].tree, Some(SUB_ID));
            assert!(
                report.anomalies()[0].detail.contains("is being deleted"),
                "{}",
                report.anomalies()[0].detail
            );
        }
    }

    #[test]
    fn a_root_item_of_the_formats_first_form_names_a_tree_that_reads_whole() {
        // The format grew the root item in place: its first form stops after the level, and a
        // filesystem made before the longer one still carries items that nothing has since
        // rewritten. Observed: the pinned checker accepts such a filesystem, for the top-level
        // tree and for a subvolume. Both are cut to that form here, and everything under each
        // reads as it does from the full item.
        let whole = a_filesystem_with_a_subvolume();
        let expected: Vec<Vec<u8>> = open(&whole)
            .walk()
            .expect("the full items")
            .into_iter()
            .map(|entry| entry.path)
            .collect();

        let mut forge = a_filesystem_with_a_subvolume();
        let short = |at: u64| {
            let mut item = root_item(at, 0, ROOT_DIR);
            item.truncate(RootItem::LEGACY_SIZE);
            item
        };
        forge.root_leaf(&[
            (
                DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                short(FS_TREE_AT),
            ),
            ref_of(b"nested"),
            (
                DiskKey::new(SUB_ID, ItemType::ROOT_ITEM, 0),
                short(SUB_TREE_AT),
            ),
            backref_of(b"nested"),
        ]);
        let mut reader = open(&forge);
        assert_eq!(reader.subvolumes().len(), 2);
        let nested = &reader.subvolumes()[1];
        assert_eq!(nested.uuid, [0; 16], "the first form records no identifier");
        for time in [nested.otime, nested.ctime, nested.stime, nested.rtime] {
            assert_eq!(time, Timestamp::from_secs(0), "nor a time");
        }
        let paths: Vec<Vec<u8>> = reader
            .walk()
            .expect("a strict walk")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(paths, expected);
        let inner = reader.lookup(b"/nested/within").expect("the nested file");
        assert_eq!(reader.read_data(&inner).expect("its bytes"), b"inside");
        assert!(reader.scan().is_clean(), "{:?}", reader.scan().anomalies());
    }

    #[test]
    fn an_entry_naming_a_subvolume_linked_elsewhere_is_an_empty_directory() {
        // A snapshot of a subvolume holding a nested one keeps the entry naming it, and the
        // nested subvolume's backref names where it was created. Here `/stub` is the kept
        // entry and `/nested` the link: `/stub` reads as an empty directory, a walk reaches
        // the nested subvolume once, under `/nested`, and a strict walk finds nothing twice.
        let forge = a_filesystem_with_a_subvolume_and(entry(
            ROOT_DIR,
            4,
            b"stub",
            DiskKey::new(SUB_ID, ItemType::ROOT_ITEM, u64::MAX),
            DirEntryType::Dir,
        ));
        let mut reader = open(&forge);
        let stub = reader.lookup(b"/stub").expect("the stub");
        assert!(stub.stub && stub.is_dir());
        assert_eq!(
            stub.tree,
            objectid::FS_TREE,
            "a stub is in the tree holding it"
        );
        assert_eq!(reader.read_dir(&stub).expect("its entries"), Vec::new());
        assert!(
            reader.lookup(b"/stub/within").is_err(),
            "nothing is under it"
        );
        let nested = reader.lookup(b"/nested/within").expect("the nested file");
        assert_eq!(reader.read_data(&nested).expect("its bytes"), b"inside");

        let paths: Vec<Vec<u8>> = reader
            .walk()
            .expect("a strict walk")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(
            paths,
            vec![
                Vec::new(),
                b"/above".to_vec(),
                b"/nested".to_vec(),
                b"/nested/within".to_vec(),
                b"/stub".to_vec(),
            ]
        );
    }

    #[test]
    fn an_entry_naming_a_subvolume_the_filesystem_no_longer_has_is_an_empty_directory() {
        // What a snapshot keeps of a nested subvolume once that subvolume is deleted: the
        // entry, naming an id no root item describes. Nothing links a subvolume there, so it
        // is the empty directory any entry no backref names is, at every level of the tree
        // and under both policies. Refusing it would make one stale entry take the whole
        // walk with it.
        const GONE: u64 = 300;
        let forge = a_filesystem_with_a_subvolume_and(entry(
            ROOT_DIR,
            4,
            b"ghost",
            DiskKey::new(GONE, ItemType::ROOT_ITEM, u64::MAX),
            DirEntryType::Dir,
        ));
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let mut reader = Reader::open_with(forge.source(), &OpenOptions::new().policy(policy))
                .expect("the filesystem opens");
            assert!(
                reader.subvolumes().iter().all(|sub| sub.id != GONE),
                "the fixture names a subvolume the filesystem has no tree for"
            );
            let ghost = reader.lookup(b"/ghost").expect("the entry resolves");
            assert!(ghost.stub && ghost.is_dir(), "{policy:?}");
            assert_eq!(ghost.inode, GONE);
            assert_eq!(reader.read_dir(&ghost).expect("its entries"), Vec::new());
            let paths: Vec<Vec<u8>> = reader
                .walk()
                .expect("a walk")
                .into_iter()
                .map(|entry| entry.path)
                .collect();
            assert_eq!(
                paths,
                vec![
                    Vec::new(),
                    b"/above".to_vec(),
                    b"/nested".to_vec(),
                    b"/nested/within".to_vec(),
                    b"/ghost".to_vec(),
                ],
                "{policy:?}"
            );
            assert!(reader.scan().is_clean(), "{:?}", reader.scan().anomalies());
        }
    }

    #[test]
    fn a_parent_component_ascends_back_out_of_the_subvolume_it_descended_into() {
        // The ascent holds the directories a resolution went through, not the inode numbers
        // they have — and this family is why. Inode 257 exists in every subvolume, so a
        // number popped off a stack would name a file in whichever tree happened to be
        // current. What comes back must be the directory that was left, tree and all.
        let forge = a_filesystem_with_a_subvolume();
        let mut reader = open(&forge);
        let above = reader.lookup(b"/above").expect("the file above the seam");
        let within = reader.lookup(b"/nested/within").expect("the nested file");
        assert_eq!(within.tree, SUB_ID);

        // Down into the subvolume and back out of it, which is a path that changes tree
        // twice.
        let ascended = reader
            .lookup(b"/nested/../above")
            .expect("out of the subvolume and back down");
        assert_eq!((ascended.tree, ascended.inode), (above.tree, above.inode));
        assert_eq!(ascended.tree, objectid::FS_TREE);

        // And back down into it again, so the ascent left the resolution where it started
        // rather than one step to the side.
        let returned = reader
            .lookup(b"/nested/../nested/within")
            .expect("back into the subvolume");
        assert_eq!((returned.tree, returned.inode), (within.tree, within.inode));

        // The subvolume's own root ascends to the directory it is mounted in, which is in
        // the tree above it.
        let seam = reader
            .lookup(b"/nested/..")
            .expect("the mount point's parent");
        assert_eq!(seam.tree, objectid::FS_TREE);
        assert_eq!(seam.inode, ROOT_DIR);
        // At the root there is nothing to ascend to, so nothing outside the filesystem can
        // be named however many of them a caller writes.
        let root = reader.root().expect("the root");
        for path in [&b"/.."[..], b"/../..", b"/nested/../../.."] {
            let stayed = reader
                .lookup(path)
                .unwrap_or_else(|e| panic!("{}: {e}", String::from_utf8_lossy(path)));
            assert_eq!((stayed.tree, stayed.inode), (root.tree, root.inode));
        }
    }

    #[test]
    fn an_inode_number_is_only_an_identity_within_its_own_subvolume() {
        // Two subvolumes each hold an inode 257 and they are different files. A reader that
        // keyed a node by its number alone would hand back one of them for the other, and
        // both are perfectly ordinary filesystems.
        let forge = a_filesystem_with_a_subvolume();
        let mut reader = open(&forge);
        let above = reader.lookup(b"/above").expect("the top-level file");
        let within = reader.lookup(b"/nested/within").expect("the nested file");
        assert_eq!(above.inode, within.inode);
        assert_ne!(above.tree, within.tree);
        assert_eq!(reader.read_data(&above).expect("bytes"), b"up\n");
        assert_eq!(reader.read_data(&within).expect("bytes"), b"inside");
    }

    #[test]
    fn a_run_of_a_file_that_was_never_written_reads_back_as_zeros() {
        // Both spellings of a gap. With `no-holes` there is no record at all and the reader
        // has to notice the absence; without it there is a record whose extent address is
        // zero. Neither may read back as whatever was on the volume.
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_holding(MODE_REG | 0o644, 12288, 4096, 1),
            ),
            // Nothing at all for the first 4 KiB, a written extent, then a recorded hole.
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 4096),
                addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 8192),
                addressed_extent(ExtentKind::Regular, 0, 0, 0, 4096),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"sparse",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        let forge = a_filesystem_holding(items);

        let mut reader = open(&forge);
        let node = reader.lookup(b"/sparse").expect("the file");
        let bytes = reader.read_data(&node).expect("its bytes");
        assert_eq!(bytes.len(), 12288);
        assert!(bytes[..4096].iter().all(|&b| b == 0), "the unrecorded gap");
        assert!(
            bytes[4096..8192].iter().all(|&b| b == DATA_BYTE),
            "the extent"
        );
        assert!(bytes[8192..].iter().all(|&b| b == 0), "the recorded hole");
        // And a read that begins inside the written run finds the record covering it rather
        // than the one keyed at or after the position.
        let mut buf = [0u8; 8];
        reader
            .read_into(&node, 5000, &mut buf)
            .expect("a read from the middle of an extent");
        assert!(buf.iter().all(|&b| b == DATA_BYTE));
    }

    /// A file whose inode is `inode` and whose extent records are `records`, linked as `/f`, on
    /// a filesystem that gives its holes records where `holes_recorded`.
    fn a_file_of_records(
        inode: Vec<u8>,
        records: Vec<(u64, Vec<u8>)>,
        holes_recorded: bool,
    ) -> Forge {
        let mut items = vec![(DiskKey::new(257, ItemType::INODE_ITEM, 0), inode)];
        items.extend(
            records
                .into_iter()
                .map(|(at, record)| (DiskKey::new(257, ItemType::EXTENT_DATA, at), record)),
        );
        items.extend(root_entry(2, b"f", 257, DirEntryType::RegFile));
        let mut forge = a_filesystem_holding(items);
        if holes_recorded {
            forge.amend_superblock(0, |sb| {
                sb.incompat_flags = sb.incompat_flags.without(IncompatFlags::NO_HOLES);
            });
        }
        forge
    }

    #[test]
    fn a_files_extent_records_are_held_to_the_bytes_its_inode_counts_and_to_covering_it() {
        const FILE: u32 = MODE_REG | 0o644;
        let data = |sectors: u64| {
            let bytes = sectors * 4096;
            addressed_extent(ExtentKind::Regular, DATA_AT, 4096 * 4, 0, bytes)
        };
        let ahead = || addressed_extent(ExtentKind::Prealloc, DATA_AT + 4096, 4096, 0, 4096);
        let hole = |sectors: u64| addressed_extent(ExtentKind::Regular, 0, 0, 0, sectors * 4096);
        let compressed = || compressed_extent(Compression::Zlib, &[0; 40], 3000);
        let bytes = |recorded: u64, held: u64| {
            format!(
                "inode 257 of subvolume 5 counts {recorded} bytes in extents, and its extent \
                 records hold {held}"
            )
        };
        let gap = |at: u64| {
            format!(
                "the extent at offset {at} of inode 257 in subvolume 5: no record covers it, and \
                 this filesystem gives every hole a record"
            )
        };
        // Each file's size, the bytes its inode counts and its records, and what is said of it
        // where the filesystem gives its holes no record and where it gives each one.
        type Row = (
            &'static str,
            u64,
            u64,
            Vec<(u64, Vec<u8>)>,
            Vec<String>,
            Vec<String>,
        );
        let sound = Vec::<String>::new;
        let rows: Vec<Row> = vec![
            ("an empty file", 0, 0, vec![], sound(), sound()),
            (
                "an inline one",
                5,
                5,
                vec![(0, inline_extent(b"hello"))],
                sound(),
                sound(),
            ),
            (
                "a compressed inline one",
                3000,
                3000,
                vec![(0, compressed())],
                sound(),
                sound(),
            ),
            (
                "one ending inside its last sector",
                5000,
                8192,
                vec![(0, data(2))],
                sound(),
                sound(),
            ),
            (
                "an inline one a write followed",
                4196,
                4101,
                vec![(0, inline_extent(b"hello")), (4096, data(1))],
                sound(),
                sound(),
            ),
            (
                "one with a recorded hole and space ahead of its end",
                12288,
                8192,
                vec![(0, data(1)), (4096, hole(2)), (12288, ahead())],
                sound(),
                sound(),
            ),
            (
                "one all hole, with no record of it",
                9000,
                0,
                vec![],
                sound(),
                vec![gap(0)],
            ),
            (
                "one with an unrecorded hole at its start",
                8192,
                4096,
                vec![(4096, data(1))],
                sound(),
                vec![gap(0)],
            ),
            (
                "one with an unrecorded hole at its end",
                9000,
                4096,
                vec![(0, data(1))],
                sound(),
                vec![gap(4096)],
            ),
            (
                "one whose last record is gone",
                8192,
                8192,
                vec![(0, data(1))],
                vec![bytes(8192, 4096)],
                vec![gap(4096), bytes(8192, 4096)],
            ),
            (
                "one whose every record is gone",
                8192,
                8192,
                vec![],
                vec![bytes(8192, 0)],
                vec![gap(0), bytes(8192, 0)],
            ),
            (
                "one with space ahead of its end and nothing between them",
                4096,
                8192,
                vec![(0, data(1)), (131_072, ahead())],
                sound(),
                sound(),
            ),
            (
                "an empty one with space ahead of its end",
                0,
                4096,
                vec![(8192, ahead())],
                sound(),
                sound(),
            ),
            (
                "one with an unrecorded hole and space ahead of its end",
                8192,
                8192,
                vec![(0, data(1)), (131_072, ahead())],
                sound(),
                vec![gap(4096)],
            ),
            (
                "one holding more than its inode counts",
                8192,
                4096,
                vec![(0, data(2))],
                vec![bytes(4096, 8192)],
                vec![bytes(4096, 8192)],
            ),
        ];
        for (what, size, nbytes, records, unrecorded, recorded) in rows {
            for (holes_recorded, says) in [(false, unrecorded), (true, recorded)] {
                let what = format!("{what}, holes recorded: {holes_recorded}");
                let inode = |nlink| inode_holding(FILE, size, nbytes, nlink);
                let forge = a_file_of_records(inode(1), records.clone(), holes_recorded);
                let mut lenient = open_leniently(&forge);
                let found: Vec<String> = lenient
                    .scan()
                    .anomalies()
                    .iter()
                    .map(|a| a.detail.clone())
                    .collect();
                let prefixed: Vec<String> = says.iter().map(|s| format!("FS_TREE: {s}")).collect();
                assert_eq!(found, prefixed, "{what}: the scan");

                // A read of one byte, which no record it touches need be wrong for. The stream
                // here is no stream, so a compressed file is held to its records and not read.
                if size == 0 || what.contains("compressed") {
                    continue;
                }
                let node = lenient.lookup(b"/f").expect("the file");
                let mut byte = [0u8; 1];
                for reads in 1..=2 {
                    lenient
                        .read_into(&node, 0, &mut byte)
                        .expect("a lenient read");
                    assert_eq!(passed(&lenient), says, "{what}: what a lenient read kept");
                    let met = FsTree::passed_deviations(&lenient).met();
                    assert_eq!(met, reads * says.len() as u64, "{what}: once for each read");
                }
                let mut strict = open(&forge);
                let read = strict.read_into(&node, 0, &mut byte).err();
                assert_eq!(
                    read.map(|e| e.to_string()).as_ref(),
                    says.first(),
                    "{what}: a strict read"
                );
            }
        }
    }

    #[test]
    fn a_scan_gives_no_verdict_on_a_file_whose_records_it_did_not_reach() {
        // The file's inode, its name and its first record are in a leaf that reads, and its
        // second record in one that does not.
        let second = (
            DiskKey::new(257, ItemType::EXTENT_DATA, 4096),
            addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
        );
        let mut first = vec![
            (
                DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            ),
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_holding(MODE_REG | 0o644, 8192, 8192, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
            ),
        ];
        first.extend(root_entry(2, b"split", 257, DirEntryType::RegFile));
        let lowest = DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0);
        let mut forge = a_filesystem_holding(Vec::new());
        let (near, far) = (SPARE_AT, SPARE_AT + NODE_SIZE as u64);
        let tree = objectid::FS_TREE;
        forge.block(near, &fs_tree(near, tree, first));
        forge.block(far, &leaf(far, tree, std::slice::from_ref(&second)));
        forge.block(
            FS_TREE_AT,
            &node(FS_TREE_AT, tree, 1, &[(lowest, near), (second.0, far)]),
        );
        forge.root_leaf(&[
            (
                DiskKey::new(tree, ItemType::ROOT_ITEM, 0),
                root_item(FS_TREE_AT, 1, ROOT_DIR),
            ),
            csum_root(),
        ]);
        let report = open(&forge).scan();
        assert!(report.is_clean(), "{:?}", report.anomalies());

        forge.break_checksum(far);
        let report = open(&forge).scan();
        assert!(!report.is_clean(), "the block is reported");
        for said in report.anomalies() {
            assert!(!said.detail.contains("257"), "{said:?}");
        }
    }

    #[test]
    fn an_entry_whose_inode_does_not_record_it_is_reported() {
        let file = |names: Vec<u8>| {
            let mut items = vec![
                (
                    DiskKey::new(257, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, 0, 2),
                ),
                (DiskKey::new(257, ItemType::INODE_REF, ROOT_DIR), names),
            ];
            items.extend(root_entry(2, b"one", 257, DirEntryType::RegFile));
            items.extend(root_entry(3, b"two", 257, DirEntryType::RegFile));
            open(&a_filesystem_holding(items)).scan()
        };
        let both = [inode_ref(2, b"one"), inode_ref(3, b"two")].concat();
        assert!(file(both).is_clean());
        let report = file(inode_ref(2, b"one"));
        let [said] = report.anomalies() else {
            panic!("{:?}", report.anomalies());
        };
        assert_eq!(said.severity, Severity::Integrity);
        assert!(
            said.detail.contains(
                "lists two at position 3, and inode 257, which the entry names, does not"
            ),
            "{said:?}"
        );
    }

    #[test]
    fn a_reader_remembers_its_verdict_on_the_files_read_last() {
        let records = vec![(
            0,
            addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
        )];
        let forge = a_file_of_records(
            inode_holding(MODE_REG | 0o644, 4096, 4096, 1),
            records,
            false,
        );
        let mut reader = open(&forge);
        let node = reader.lookup(b"/f").expect("the file");
        let mut byte = [0u8; 1];
        // One of them read between reads of others is judged once, and the oldest makes room.
        for number in 0..2 * JUDGED as u64 {
            for inode in [node.inode, 1000 + number] {
                let mut asked = node;
                asked.inode = inode;
                asked.item.nbytes = if inode == node.inode { 4096 } else { 0 };
                reader.read_into(&asked, 0, &mut byte).expect("a read");
            }
            assert!(reader.judged.len() <= JUDGED);
        }
        assert_eq!(reader.judged.len(), JUDGED);
    }

    #[test]
    fn an_inode_with_no_name_is_reported_unless_it_is_recorded_as_being_deleted() {
        let lost = |nlink: u32| {
            vec![
                (
                    DiskKey::new(257, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, 4, nlink),
                ),
                (
                    DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                    inline_extent(b"lost"),
                ),
            ]
        };
        let orphan = (
            DiskKey::new(objectid::ORPHAN, ItemType::ORPHAN_ITEM, 257),
            Vec::new(),
        );
        for nlink in [0, 1] {
            let mut reader = open(&a_filesystem_holding(lost(nlink)));
            let report = reader.scan();
            assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
            let said = &report.anomalies()[0];
            assert_eq!(said.severity, Severity::Integrity);
            assert!(said.detail.contains("inode 257, of 4 bytes"), "{said:?}");

            let mut items = lost(nlink);
            items.push(orphan.clone());
            let report = open(&a_filesystem_holding(items)).scan();
            assert!(report.is_clean(), "{:?}", report.anomalies());
        }
    }

    #[test]
    fn an_inode_asked_for_by_number_is_held_to_its_file_type() {
        let forge = hostile("an inode of no file type");
        assert!(matches!(
            open(&forge).inode(objectid::FS_TREE, 257),
            Err(ReadError::BadInodeType { inode: 257, .. })
        ));
        let mut lenient = open_leniently(&forge);
        assert_eq!(
            lenient
                .inode(objectid::FS_TREE, 257)
                .expect("read on")
                .inode,
            257
        );
        assert_eq!(passed(&lenient).len(), 1, "{:?}", passed(&lenient));
    }

    #[test]
    fn a_preallocated_extent_reads_back_as_zeros_rather_than_as_what_is_on_the_volume() {
        // An extent that has been allocated and not written holds whatever the volume held
        // before it. Handing that back would be handing back another file's deleted bytes.
        // The checksum tree covers the sector ahead of it and the one behind, and not it.
        let on_the_volume = [DATA_BYTE; 3 * 4096];
        let reserved = |at: u64, sectors: u64| {
            let items = a_file(
                b"reserved",
                MODE_REG | 0o644,
                sectors * 4096,
                addressed_extent(ExtentKind::Prealloc, DATA_AT, 3 * 4096, at, sectors * 4096),
            );
            let mut forge = a_checksummed_filesystem_holding(items, &on_the_volume, &[]);
            let sum = |sector: u64| {
                (
                    DiskKey::new(
                        objectid::EXTENT_CSUM,
                        ItemType::EXTENT_CSUM,
                        DATA_AT + sector * 4096,
                    ),
                    crate::btrfs::ondisk::crc32c_over(&on_the_volume[..4096])
                        .to_le_bytes()
                        .to_vec(),
                )
            };
            forge.block(
                CSUM_TREE_AT,
                &leaf(CSUM_TREE_AT, objectid::CSUM_TREE, &[sum(0), sum(2)]),
            );
            forge
        };
        let forge = reserved(4096, 1);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/reserved").expect("the file");
        assert_eq!(reader.read_data(&node).expect("its bytes"), [0; 4096]);
        assert!(reader.scan().is_clean());

        // Checksums are recorded for bytes that were written, so a record saying its run never
        // was contradicts one that covers any sector of it, the first or a later one: the
        // zeros a read of it returns are not what the file holds.
        for (at, sectors) in [(0, 2), (4096, 2)] {
            let forge = reserved(at, sectors);
            let mut reader = open(&forge);
            let node = reader.lookup(b"/reserved").expect("the file");
            assert!(matches!(
                reader.read_data(&node),
                Err(ReadError::BadExtent { inode: 257, fault, .. })
                    if fault.contains("never written")
            ));
            let mut reader = open_leniently(&forge);
            assert_eq!(
                reader.read_data(&node).expect("a lenient read"),
                [0; 8192],
                "as the record has it"
            );
            assert_eq!(passed(&reader).len(), 1, "{:?}", passed(&reader));
            let report = reader.scan();
            assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
            assert!(report.anomalies()[0].detail.contains("never written"));
        }
    }

    #[test]
    fn an_extent_whose_run_leaves_the_extent_it_names_is_refused() {
        // The bound that matters most in this module: the record's own numbers decide which
        // bytes of the volume are handed back under this file's name, so a run reaching past
        // the extent would return whatever follows it — another file's contents, or metadata.
        let forge = a_filesystem_holding(a_file(
            b"overreaching",
            MODE_REG | 0o644,
            4096,
            // The extent is 512 bytes long and the record claims 4096 of it.
            addressed_extent(ExtentKind::Regular, DATA_AT, 512, 0, 4096),
        ));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/overreaching").expect("the file");
        assert!(matches!(
            reader.read_data(&node),
            Err(ReadError::BadExtent { .. })
        ));
    }

    #[test]
    fn an_extent_encoded_in_a_way_the_format_has_not_defined_is_refused_by_its_byte() {
        // A filesystem that may be entirely well-formed and is beyond every build of this
        // crate, because the byte names nothing any release of the format defines. What the
        // refusal must not be is a read of the encoded bytes as though they were the file's.
        let record = compressed_extent(Compression::Unknown(9), b"encoded somehow", 4096);
        let forge = a_filesystem_holding(a_file(b"squeezed", MODE_REG | 0o644, 4096, record));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/squeezed").expect("the file");
        let err = reader.read_data(&node).expect_err("an encoded extent");
        assert!(matches!(
            err,
            ReadError::UnsupportedCompression { compression: 9, .. }
        ));
        assert!(
            format!("{err}").contains("an algorithm the format has not defined"),
            "{err}"
        );
    }

    /// One payload and the zlib stream it compresses to.
    ///
    /// Recorded rather than produced: this crate writes no compressed extent, so the fixture
    /// has to come from something that does — here `python3 -c "import zlib;
    /// zlib.compress(b'ferrosys' * 8, 9)"`. The payload repeats, which is what makes the
    /// stream shorter than what it stands for and therefore a compressed extent at all.
    #[cfg(feature = "zlib")]
    const ZLIB_STREAM: &[u8] = &[
        0x78, 0xda, 0x4b, 0x4b, 0x2d, 0x2a, 0xca, 0x2f, 0xae, 0x2c, 0x4e, 0x23, 0x93, 0x06, 0x00,
        0x88, 0x65, 0x1b, 0xe9,
    ];

    #[cfg(feature = "zlib")]
    fn zlib_payload() -> Vec<u8> {
        b"ferrosys".repeat(8)
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn a_compressed_extent_reads_back_as_the_bytes_it_stands_for() {
        // Both shapes a compressed extent takes, because the two reach the stream by
        // different routes: an inline record carries it inside the item, and an addressed one
        // names a run of logical space holding it.
        let want = zlib_payload();

        let record = compressed_extent(Compression::Zlib, ZLIB_STREAM, want.len() as u64);
        let forge = a_filesystem_holding(a_file(
            b"inline",
            MODE_REG | 0o644,
            want.len() as u64,
            record,
        ));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/inline").expect("the file");
        assert_eq!(reader.read_data(&node).expect("it decodes"), want);

        let mut record = addressed_extent(
            ExtentKind::Regular,
            DATA_AT,
            ZLIB_STREAM.len() as u64,
            0,
            64,
        );
        record[16] = Compression::Zlib.to_u8();
        // `ram_bytes` is what the *extent* expands to, which for a record covering all of it
        // is also what the record covers.
        record[8..16].copy_from_slice(&(want.len() as u64).to_le_bytes());
        // The checksum tree vouches for the stream as the volume holds it, which is what a
        // read holds a compressed extent to before expanding it.
        let forge = a_checksummed_filesystem_holding(
            a_file(b"addressed", MODE_REG | 0o644, want.len() as u64, record),
            ZLIB_STREAM,
            ZLIB_STREAM,
        );
        let mut reader = open(&forge);
        let node = reader.lookup(b"/addressed").expect("the file");
        assert_eq!(reader.read_data(&node).expect("it decodes"), want);

        // And a read from the middle of it, which is the case the expansion exists for: the
        // stream says nothing about where a position in the file lands, so the whole extent
        // is undone and the window taken from what it became.
        let mut middle = [0u8; 8];
        assert_eq!(
            reader
                .read_into(&node, 20, &mut middle)
                .expect("it decodes"),
            8
        );
        assert_eq!(&middle, &want[20..28]);
    }

    /// A file of [`a_filesystem_sharing_a_stream`]: its name, its length, its inode's flags, and
    /// how much its record covers and says the extent expands to.
    #[cfg(feature = "zlib")]
    type Sharer<'a> = (&'a [u8], u64, InodeFlags, u64);

    /// A filesystem of files sharing one compressed extent, [`ZLIB_STREAM`]. The checksum tree
    /// vouches for `vouched`.
    #[cfg(feature = "zlib")]
    fn a_filesystem_sharing_a_stream(files: &[Sharer<'_>], vouched: &[u8]) -> Forge {
        let mut items = Vec::new();
        for (n, &(name, size, flags, declared)) in files.iter().enumerate() {
            let id = 257 + n as u64;
            let mut inode = inode_holding(MODE_REG | 0o644, size, declared, 1);
            inode[64] = flags.bits() as u8;
            items.push((DiskKey::new(id, ItemType::INODE_ITEM, 0), inode));
            let mut record = addressed_extent(
                ExtentKind::Regular,
                DATA_AT,
                ZLIB_STREAM.len() as u64,
                0,
                declared,
            );
            record[8..16].copy_from_slice(&declared.to_le_bytes());
            record[16] = Compression::Zlib.to_u8();
            items.push((DiskKey::new(id, ItemType::EXTENT_DATA, 0), record));
            items.extend(entry(
                ROOT_DIR,
                2 + n as u64,
                name,
                DiskKey::new(id, ItemType::INODE_ITEM, 0),
                DirEntryType::RegFile,
            ));
        }
        a_checksummed_filesystem_holding(items, ZLIB_STREAM, vouched)
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn an_expansion_held_for_one_file_hides_no_fault_from_another() {
        // Three files over one extent. The first is held to no checksum, the second is, and the
        // third reads past where the stream stops. Reading any of them expands the extent, and
        // what is held of it answers only for what it was held to.
        let files: [Sharer<'_>; 3] = [
            (b"plain", 64, InodeFlags::NODATASUM, 4096),
            (b"held", 64, InodeFlags::NONE, 4096),
            (b"long", 4096, InodeFlags::NODATASUM, 4096),
        ];
        let mut damaged = ZLIB_STREAM.to_vec();
        damaged[0] ^= 1;
        let mut out = [0u8; 8];

        // The checksum tree records another stream than the volume holds.
        let forge = a_filesystem_sharing_a_stream(&files, &damaged);
        let mut reader = open(&forge);
        let [plain, held, long] =
            [&b"/plain"[..], b"/held", b"/long"].map(|path| reader.lookup(path).expect("the file"));
        for turn in 0..3 {
            let read = reader.read_into(&plain, 8, &mut out).expect("no checksum");
            assert_eq!(&out[..read], b"ferrosys", "{turn}");
            assert!(
                matches!(
                    reader.read_into(&held, 8, &mut out),
                    Err(ReadError::DataChecksum { logical: DATA_AT })
                ),
                "{turn}"
            );
            assert!(
                matches!(
                    reader.read_into(&long, 8, &mut out),
                    Err(ReadError::BadCompressedExtent { inode: 259, .. })
                ),
                "{turn}"
            );
        }

        // A lenient read goes past the checksum each time, and says so each time.
        let options = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut reader = Reader::open_with(forge.source(), &options).expect("it opens");
        let held = reader.lookup(b"/held").expect("the file");
        for _ in 0..3 {
            let met = reader.passed_deviations().met();
            reader.read_into(&held, 8, &mut out).expect("handed out");
            assert!(reader.passed_deviations().met() > met);
        }
        assert_eq!(reader.unverified_data().count(), 1);

        // Each read of a stream that lies in a listed range says which part of the file is in
        // doubt for it.
        let forge = a_filesystem_sharing_a_stream(&files, ZLIB_STREAM);
        let at = forge.physical(DATA_AT);
        let listed =
            crate::BadRanges::parse(format!("{at} 1 sector\n").as_bytes()).expect("a list");
        let mut reader = Reader::open_with(forge.source(), &options.clone().bad_ranges(listed))
            .expect("it opens");
        let held = reader.lookup(b"/held").expect("the file");
        for at in [8, 16, 8] {
            reader.read_into(&held, at, &mut out).expect("handed out");
            let doubt = reader.passed_deviations().bad_content();
            let parts: Vec<_> = doubt
                .iter()
                .map(|part| (part.offset, part.length))
                .collect();
            assert_eq!(parts, [(at, 8)]);
        }

        // Vouched for, one expansion serves every read of the file.
        let mut reader = open(&forge);
        let held = reader.lookup(b"/held").expect("the file");
        let mut whole = Vec::new();
        for at in 0..64 {
            let mut byte = [0u8];
            assert_eq!(reader.read_into(&held, at, &mut byte).expect("a byte"), 1);
            whole.extend(byte);
        }
        assert_eq!(whole, zlib_payload());
        let key = (
            Stream {
                logical: DATA_AT,
                stored: ZLIB_STREAM.len() as u64,
                declared: 4096,
                compression: Compression::Zlib.to_u8(),
            },
            true,
        );
        let mark = Expanded {
            bytes: vec![b'!'; 4096],
            produced: 64,
        };
        reader.expanded.insert(key, mark);
        reader.read_into(&held, 8, &mut out).expect("what is held");
        assert_eq!(&out, b"!!!!!!!!", "what is held answers");
    }

    /// The inodes of the files a scan of `forge` that reads data finds a fault in, each with
    /// whether the fault is of its checksums.
    #[cfg(feature = "zlib")]
    fn files_at_fault(forge: &Forge) -> Vec<(u64, bool)> {
        let report = open(forge).scan_with_data();
        report
            .anomalies()
            .iter()
            .map(|anomaly| {
                let (_, after) = anomaly.detail.split_once("inode ").expect("a file");
                let digits = after.find(|c: char| !c.is_ascii_digit()).expect("words");
                let inode = after[..digits].parse().expect("a number");
                (inode, anomaly.category == Category::Data)
            })
            .collect()
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn a_scan_that_reads_shared_data_once_names_every_file_a_fault_of_it_is_in() {
        // An extent that holds is read for the first file that leads to it. One that does not
        // is every file's own fault, whichever file came first and whatever it was held to.
        let (sums, none) = (InodeFlags::NONE, InodeFlags::NODATASUM);
        let mut damaged = ZLIB_STREAM.to_vec();
        damaged[0] ^= 1;

        // A checksum that fails, after a file that is held to none.
        let files: [Sharer<'_>; 4] = [
            (b"a", 64, none, 64),
            (b"b", 64, sums, 64),
            (b"c", 64, sums, 64),
            (b"d", 64, none, 64),
        ];
        let forge = a_filesystem_sharing_a_stream(&files, &damaged);
        assert_eq!(files_at_fault(&forge), [(258, true), (259, true)]);
        let forge = a_filesystem_sharing_a_stream(&files, ZLIB_STREAM);
        assert_eq!(files_at_fault(&forge), []);

        // A stream that stops short of what one file reads and not of what another does.
        let files: [Sharer<'_>; 4] = [
            (b"a", 64, sums, 4096),
            (b"b", 4096, sums, 4096),
            (b"c", 64, sums, 4096),
            (b"d", 4096, sums, 4096),
        ];
        let forge = a_filesystem_sharing_a_stream(&files, ZLIB_STREAM);
        assert_eq!(files_at_fault(&forge), [(258, false), (260, false)]);

        // A record declaring another length than the one the stream was found to produce.
        let files: [Sharer<'_>; 4] = [
            (b"a", 64, sums, 64),
            (b"b", 64, sums, 32),
            (b"c", 64, sums, 64),
            (b"d", 64, sums, 32),
        ];
        let forge = a_filesystem_sharing_a_stream(&files, ZLIB_STREAM);
        assert_eq!(files_at_fault(&forge), [(258, false), (260, false)]);
    }

    #[test]
    fn a_fault_in_data_two_subvolumes_share_is_named_in_each() {
        // A snapshot begins as a second root item naming the blocks of the tree it was taken of.
        let scanned = |on_the_volume: &[u8]| {
            let mut forge = a_filesystem_with_checksums(on_the_volume, &[DATA_BYTE; 4096]);
            let snapshot = objectid::FIRST_FREE;
            forge.root_leaf(&[
                (
                    DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                    root_item(FS_TREE_AT, 0, ROOT_DIR),
                ),
                csum_root(),
                (
                    DiskKey::new(snapshot, ItemType::ROOT_ITEM, 0),
                    root_item(FS_TREE_AT, 0, ROOT_DIR),
                ),
            ]);
            let options = OpenOptions::new().policy(ReadPolicy::Lenient);
            let mut reader = Reader::open_with(forge.source(), &options).expect("it opens");
            let report = reader.scan_with_data();
            let data = report
                .anomalies()
                .iter()
                .filter(|anomaly| anomaly.category == Category::Data);
            data.map(|anomaly| (anomaly.tree, anomaly.logical))
                .collect::<Vec<_>>()
        };
        assert_eq!(scanned(&[DATA_BYTE; 4096]), []);
        let mut decayed = [DATA_BYTE; 4096];
        decayed[9] ^= 1;
        assert_eq!(
            scanned(&decayed),
            [
                (Some(objectid::FS_TREE), Some(DATA_AT)),
                (Some(objectid::FIRST_FREE), Some(DATA_AT)),
            ]
        );
    }

    #[test]
    fn a_pass_reads_the_sectors_it_has_not_found_sound() {
        const SECTOR: u64 = 4096;
        let at = |n: u64| n * SECTOR;
        let mut sound = Sound::new();
        sound.add(at(4)..at(6), SECTOR);
        // Up to what is held, past it, and on to the end.
        assert_eq!(sound.first_unheld(at(2)..at(9), SECTOR), at(2));
        assert_eq!(sound.first_held(at(2)..at(9), SECTOR, at(100)), at(4));
        assert_eq!(sound.first_unheld(at(4)..at(9), SECTOR), at(6));
        assert_eq!(sound.first_held(at(6)..at(9), SECTOR, at(100)), at(9));
        assert_eq!(sound.first_unheld(at(4)..at(6), SECTOR), at(6));
        // No more than a window at once.
        assert_eq!(sound.first_held(at(6)..at(9), SECTOR, at(2)), at(8));
        // A run that stops inside a sector is held to a checksum of what is there, so what is
        // held of the whole sector answers nothing about it, and it is held as no sector.
        assert_eq!(sound.first_unheld(at(5)..at(5) + 100, SECTOR), at(5));
        sound.add(at(7)..at(7) + 100, SECTOR);
        assert_eq!(sound.first_unheld(at(7)..at(8), SECTOR), at(7));
        // Neither is one that begins inside a sector, or past those a number reaches.
        sound.add(at(9) + 1..at(11) + 1, SECTOR);
        assert_eq!(sound.first_unheld(at(9) + 1..at(11) + 1, SECTOR), at(9) + 1);
        assert_eq!(sound.first_unheld(at(9)..at(11), SECTOR), at(9));
        let far = at(1 << 32);
        sound.add(far..far + SECTOR, SECTOR);
        assert_eq!(sound.first_unheld(far..far + SECTOR, SECTOR), far);
        assert_eq!(sound.first_unheld(0..SECTOR, SECTOR), 0);
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn a_compressed_extent_that_does_not_decode_is_a_fault_in_the_filesystem() {
        // Apart from an algorithm this build has no decoder for, which is a filesystem that
        // is sound and beyond it. Here the build *does* decode the algorithm and the bytes
        // are not a stream of it, which is damage and says so.
        let record = compressed_extent(Compression::Zlib, b"not a stream", 64);
        let forge = a_filesystem_holding(a_file(b"damaged", MODE_REG | 0o644, 64, record));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/damaged").expect("the file");
        assert!(matches!(
            reader.read_data(&node),
            Err(ReadError::BadCompressedExtent { .. })
        ));
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn a_record_expanding_to_more_than_the_format_compresses_in_is_refused_before_it_costs_it() {
        // The bound that keeps a crafted record from being an allocation. The expanded length
        // is a number the image supplied and it is the size of a buffer, so a record naming a
        // gibibyte must cost a refusal rather than a gibibyte.
        let mut record = compressed_extent(Compression::Zlib, ZLIB_STREAM, 64);
        record[8..16].copy_from_slice(&(1u64 << 30).to_le_bytes());
        let forge = a_filesystem_holding(a_file(b"greedy", MODE_REG | 0o644, 1 << 30, record));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/greedy").expect("the file");
        let mut out = [0u8; 64];
        assert!(matches!(
            reader.read_into(&node, 0, &mut out),
            Err(ReadError::BadExtent { .. })
        ));
    }

    #[test]
    fn a_directory_reachable_from_itself_is_refused_strictly_and_descended_once_leniently() {
        // No formatter writes this and a crafted image is exactly where it appears. Nothing
        // about a bound on one entry sees it: every record is well-formed, and a walk that
        // followed the entries would not terminate. A btrfs directory has one name, so a
        // strict walk refuses the filesystem for the repeat.
        let mut items = vec![(
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            inode_item(MODE_DIR | 0o755, 0, 1),
        )];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"down",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::Dir,
        ));
        items.extend(entry(
            257,
            2,
            b"up",
            DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
            DirEntryType::Dir,
        ));
        let forge = a_filesystem_holding(items);
        assert!(matches!(
            open(&forge).walk(),
            Err(ReadError::RepeatedDirectory {
                inode: ROOT_DIR,
                ..
            })
        ));
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a forged filesystem");
        let paths: Vec<Vec<u8>> = reader
            .walk()
            .expect("a lenient walk terminates")
            .into_iter()
            .map(|walked| walked.path)
            .collect();
        // The second name for the root is yielded, because it is a name the filesystem holds.
        // What does not happen is descending into it, which is what would not terminate.
        assert_eq!(
            paths,
            vec![Vec::new(), b"/down".to_vec(), b"/down/up".to_vec()]
        );
    }

    #[test]
    fn a_name_no_directory_can_hold_stops_a_walk_rather_than_becoming_a_path() {
        // A name carrying a separator would traverse out of its own directory in every path
        // built from it, which is what an extraction would then write.
        let forge = a_filesystem_holding(a_file(
            b"../escape",
            MODE_REG | 0o644,
            0,
            inline_extent(b""),
        ));
        let mut reader = open(&forge);
        assert!(matches!(reader.walk(), Err(ReadError::HostileName { .. })));
        // And it is unreachable as a path, which is the other half of the same claim: written
        // out, the name is an ascent and then a component, so what a resolution looks for is
        // an entry called `escape` in the root — a name this filesystem does not hold. The
        // entry it does hold cannot be named at all, which is what refusing it where it is
        // read is for.
        assert!(matches!(
            reader.lookup(b"/../escape"),
            Err(ReadError::NotFound { .. })
        ));
    }

    /// A filesystem holding one addressed file and a checksum tree covering `covering` — which
    /// is the bytes the extent is *said* to hold, and need not be the bytes on the volume.
    fn a_filesystem_with_checksums(on_the_volume: &[u8], covering: &[u8]) -> Forge {
        let items = a_file(
            b"data",
            MODE_REG | 0o644,
            4096,
            addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
        );
        a_checksummed_filesystem_holding(items, on_the_volume, covering)
    }

    /// A filesystem whose root holds `items`, with `on_the_volume` at the data address and the
    /// checksum tree recording one checksum per sector of `covering` from there.
    fn a_checksummed_filesystem_holding(
        items: Vec<(DiskKey, Vec<u8>)>,
        on_the_volume: &[u8],
        covering: &[u8],
    ) -> Forge {
        let mut forge = Forge::new();
        let mut all = vec![(
            DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
            inode_item(MODE_DIR | 0o755, 0, 1),
        )];
        all.extend(items);
        forge.block(FS_TREE_AT, &fs_tree(FS_TREE_AT, objectid::FS_TREE, all));
        forge.data(DATA_AT, on_the_volume);
        forge.block(CSUM_TREE_AT, &csum_tree(DATA_AT, covering));
        // In key order, which the format requires of every tree and a walk checks: the
        // filesystem tree is 5 and the checksum tree is 7.
        forge.root_leaf(&[
            (
                DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                root_item(FS_TREE_AT, 0, ROOT_DIR),
            ),
            csum_root(),
        ]);
        forge
    }

    #[test]
    fn a_files_bytes_are_held_against_the_checksums_the_filesystem_recorded_for_them() {
        // The check no other family here can make: every tree is well-formed, every metadata
        // block verifies, and the bytes of the file are still not the bytes that were written.
        let bytes = [DATA_BYTE; 4096];
        let forge = a_filesystem_with_checksums(&bytes, &bytes);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        reader.verify_data(&node).expect("the bytes are the bytes");

        // One byte of the volume changed, with nothing else touched — which is exactly the
        // damage a medium does and the one an ordinary read hands straight back.
        let mut decayed = bytes;
        decayed[100] ^= 0xff;
        let forge = a_filesystem_with_checksums(&decayed, &bytes);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        assert!(matches!(
            reader.verify_data(&node),
            Err(ReadError::DataChecksum { logical }) if logical == DATA_AT
        ));
        // A strict read holds every sector it hands out to the same checksums, whichever way
        // the bytes are asked for, and stops at the one that does not match.
        assert!(matches!(
            reader.read_data(&node),
            Err(ReadError::DataChecksum { logical }) if logical == DATA_AT
        ));
        let mut part = [0u8; 16];
        assert!(matches!(
            reader.read_into(&node, 2000, &mut part),
            Err(ReadError::DataChecksum { logical }) if logical == DATA_AT
        ));
        assert!(matches!(
            reader.read_data_to(&node, std::io::sink()),
            Err(ReadError::DataChecksum { .. })
        ));
        assert_eq!(
            reader.unverified_data().count(),
            0,
            "a strict read keeps none"
        );

        // A lenient read hands the bytes out as the volume holds them, which may be all that
        // is left of the file, and keeps the sector it has no assurance of.
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("it opens");
        let node = reader.lookup(b"/data").expect("the file");
        assert_eq!(
            reader
                .read_data(&node)
                .expect("a lenient read hands it out")[100],
            DATA_BYTE ^ 0xff
        );
        // Read again, a window at a time: the sector is one sector however often it is met.
        reader
            .read_into(&node, 2000, &mut part)
            .expect("a lenient read");
        assert_eq!(
            reader.unverified_data().copied().collect::<Vec<_>>(),
            vec![UnverifiedData {
                tree: objectid::FS_TREE,
                inode: 257,
                logical: DATA_AT,
                mismatch: true,
            }]
        );
    }

    #[test]
    fn a_read_from_the_middle_of_a_sector_is_held_to_the_whole_sectors_checksum() {
        // A checksum covers a sector, and a read may ask for sixteen bytes of one. The sector
        // is read whole and held to its checksum, and the sixteen bytes are taken from it: a
        // read that checked only what it was asked for would have nothing to check them
        // against.
        let mut bytes = [DATA_BYTE; 4096];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = (at % 251) as u8;
        }
        let forge = a_filesystem_with_checksums(&bytes, &bytes);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        let mut part = [0u8; 16];
        assert_eq!(
            reader.read_into(&node, 2000, &mut part).expect("it reads"),
            16
        );
        assert_eq!(part, bytes[2000..2016]);
        // The damage is outside the bytes asked for and inside the sector they are in.
        let mut decayed = bytes;
        decayed[5] ^= 1;
        let forge = a_filesystem_with_checksums(&decayed, &bytes);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        assert!(matches!(
            reader.read_into(&node, 2000, &mut part),
            Err(ReadError::DataChecksum { logical }) if logical == DATA_AT
        ));
    }

    #[test]
    fn a_share_of_an_extent_ending_where_no_sector_can_is_refused_rather_than_rounded() {
        // The record's end is inside the address space and the sector holding it is not, so
        // rounding it up has no answer. A share rounded past the space is a run of bytes at
        // wherever the arithmetic came back round to.
        for (offset, num_bytes) in [
            (u64::MAX - 100, 50),
            (u64::MAX - 100, 100),
            (u64::MAX - 4094, 1),
            // Past the space before it is rounded.
            (u64::MAX - 100, 101),
        ] {
            let forge = a_filesystem_holding(a_file(
                b"far",
                MODE_REG | 0o644,
                4096,
                addressed_extent(ExtentKind::Regular, DATA_AT, 4096, offset, num_bytes),
            ));
            let mut reader = open(&forge);
            let node = reader.lookup(b"/far").expect("the file");
            assert!(
                matches!(
                    reader.verify_data(&node),
                    Err(ReadError::BadExtent { inode: 257, .. })
                ),
                "{num_bytes} from {offset}"
            );
        }
    }

    #[test]
    fn a_record_over_part_of_an_extent_is_held_to_its_own_sectors() {
        // A write into part of a preallocated extent leaves a regular record over the written
        // sector, which carries a checksum, and a preallocated one over the rest, which does
        // not. What the file reads through the regular record is what has a checksum.
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 8192, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                addressed_extent(ExtentKind::Regular, DATA_AT, 8192, 0, 4096),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 4096),
                addressed_extent(ExtentKind::Prealloc, DATA_AT, 8192, 4096, 4096),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"part",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        let mut on_the_volume = vec![0u8; 8192];
        on_the_volume[..4096].fill(DATA_BYTE);
        let forge = a_checksummed_filesystem_holding(items, &on_the_volume, &on_the_volume[..4096]);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/part").expect("the file");
        reader
            .verify_data(&node)
            .expect("the written sector verifies, and the rest holds nothing to check");
    }

    #[test]
    fn a_file_with_no_checksum_recorded_for_it_is_reported_rather_than_passed() {
        // A run with no record is not a run that verified. Treating a missing checksum as a
        // pass would make the whole check vacuous on an image whose checksum tree was lost.
        let forge = a_filesystem_with_checksums(&[DATA_BYTE; 4096], &[]);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/data").expect("the file");
        assert!(matches!(
            reader.verify_data(&node),
            Err(ReadError::MissingDataChecksum { .. })
        ));
    }

    #[test]
    fn a_file_the_filesystem_does_not_checksum_is_not_held_to_one() {
        // `NODATASUM` says there is nothing recorded, so asking for a checksum would report a
        // healthy file as one whose checksums are missing.
        let mut record = inode_item(MODE_REG | 0o644, 4096, 1);
        // The flags word sits at offset 64 of an inode item.
        record[64] = InodeFlags::NODATASUM.bits() as u8;
        let mut items = vec![
            (DiskKey::new(257, ItemType::INODE_ITEM, 0), record),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"raw",
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            DirEntryType::RegFile,
        ));
        let forge = a_filesystem_holding(items);
        let mut reader = open(&forge);
        let node = reader.lookup(b"/raw").expect("the file");
        assert!(node.item.flags.contains(InodeFlags::NODATASUM));
        reader
            .verify_data(&node)
            .expect("nothing is recorded, so nothing is held against");
        // And a hole or a preallocated extent has nothing to check either, on a filesystem
        // that does checksum — so a file of them verifies without a checksum tree being
        // consulted at all.
        let forge = a_filesystem_holding(a_file(
            b"reserved",
            MODE_REG | 0o644,
            4096,
            addressed_extent(ExtentKind::Prealloc, DATA_AT, 4096, 0, 4096),
        ));
        let mut reader = open(&forge);
        let node = reader.lookup(b"/reserved").expect("the file");
        reader.verify_data(&node).expect("nothing has been written");
    }

    #[test]
    fn a_device_longer_than_its_region_is_found_short_and_one_inside_it_is_not() {
        // The forged device a mebibyte into a disk, and a neighbour's bytes after it. The
        // device's only copy of the superblock and its one chunk lie in its first 384 KiB, so
        // a region of 512 KiB holds everything a read reaches, and is still short of the
        // device: a strict read refuses it, and a lenient one reads on and names it.
        const BASE: u64 = 1 << 20;
        let mut device = Vec::new();
        std::io::Read::read_to_end(&mut Forge::populated().source(), &mut device)
            .expect("the forged device");
        let len = device.len() as u64;
        let mut disk = vec![0u8; BASE as usize];
        disk.extend_from_slice(&device);
        disk.extend(vec![0xee; 1 << 20]);
        let open = |len: Option<u64>, policy| {
            let mut options = OpenOptions::new().base(BASE).policy(policy);
            options.len = len;
            Reader::open_with(std::io::Cursor::new(disk.as_slice()), &options)
        };
        let scan = |len: Option<u64>| open(len, ReadPolicy::Lenient).expect("open").scan();

        let held = 512 << 10;
        assert!(matches!(
            open(Some(held), ReadPolicy::Strict).err(),
            Some(ReadError::ShortSource { device, held: 524_288 }) if device == len
        ));
        let mut lenient = open(Some(held), ReadPolicy::Lenient).expect("open");
        assert_eq!(passed(&lenient).len(), 1, "{:?}", passed(&lenient));
        assert!(lenient.walk().is_ok());
        let report = scan(Some(held));
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
        let short = &report.anomalies()[0];
        assert_eq!(
            (short.category, short.severity),
            (Category::Superblock, Severity::Structural)
        );
        assert!(
            short.detail.contains(&format!(
                "records {len} bytes and the source holds {}",
                512 << 10
            )),
            "{}",
            short.detail
        );
        for len in [Some(len), None] {
            let report = scan(len);
            assert!(report.is_clean(), "{len:?}: {:?}", report.anomalies());
            open(len, ReadPolicy::Strict).expect("a strict read opens the whole device");
        }
    }

    #[test]
    fn a_filesystem_nothing_is_wrong_with_scans_clean() {
        let forge = Forge::populated();
        let mut reader = open(&forge);
        let report = reader.scan();
        assert!(report.is_clean(), "{:?}", report.anomalies());
        assert!(!report.is_truncated());
    }

    #[test]
    fn a_filesystem_that_was_not_cleanly_unmounted_says_what_is_missing() {
        // Every byte read is trustworthy and a driver leaves this state, and the filesystem
        // genuinely holds writes the committed trees do not. So a strict read, which answers
        // only for a filesystem it read whole, refuses it by name; a lenient one reads the
        // last committed transaction; and the scan says what is missing rather than which
        // field held an unexpected value.
        let mut forge = Forge::populated();
        forge.amend_superblock(0, |sb| sb.log_root = FS_TREE_AT);
        assert!(matches!(
            Reader::open(forge.source()),
            Err(ReadError::LiveLogTree { log_root }) if log_root == FS_TREE_AT
        ));
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient read opens it");
        let report = reader.scan();
        let logged: Vec<&Anomaly> = report
            .anomalies()
            .iter()
            .filter(|a| a.category == Category::Superblock)
            .collect();
        assert_eq!(logged.len(), 1);
        // The grade a strict read refuses at, which is what holds the scan and the read to
        // each other: what one refuses, the other names.
        assert_eq!(logged[0].severity, Severity::Conformance);
        assert!(ReadPolicy::Strict.is_fatal(logged[0].severity));
        // The sentence every family says of a filesystem left mounted, and then what this
        // family's record adds to it.
        assert!(
            logged[0]
                .detail
                .starts_with(crate::finding::NOT_CLEANLY_UNMOUNTED),
            "{}",
            logged[0].detail
        );
        assert!(logged[0].detail.contains("last committed transaction"));
        // A scan reports rather than refuses, so the filesystem still reads.
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert_eq!(reader.read_data(&node).expect("its bytes"), b"hello\n");
    }

    /// Everything a strict extraction does to a filesystem: walk every name, say what each is,
    /// read its attributes, and read every file and link whole.
    fn read_strictly(forge: &Forge) -> Result<usize, TreeError> {
        let mut reader = Reader::open(forge.source()).map_err(TreeError::from)?;
        let mut reached = 0;
        FsTree::walk_tree::<TreeError, _>(&mut reader, |reader, entry| {
            reached += 1;
            FsTree::stat(reader, &entry.node, &Synthesis::default())?;
            match entry.kind {
                NodeKind::File { .. } => {
                    reader.read_data(&entry.node).map_err(TreeError::from)?;
                }
                NodeKind::Symlink => {
                    reader.link_target(&entry.node).map_err(TreeError::from)?;
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(reached)
    }

    /// One entry of the root directory, as the two records it is written as.
    fn root_entry(
        index: u64,
        name: &[u8],
        inode: u64,
        kind: DirEntryType,
    ) -> Vec<(DiskKey, Vec<u8>)> {
        entry(
            ROOT_DIR,
            index,
            name,
            DiskKey::new(inode, ItemType::INODE_ITEM, 0),
            kind,
        )
    }

    /// The filesystems of the gate below: each wrong in one stated way, and what a scan says
    /// of it.
    fn hostile_filesystems() -> Vec<(&'static str, Forge, &'static str)> {
        let file = |inode: u64, bytes: &[u8]| {
            vec![
                (
                    DiskKey::new(inode, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_REG | 0o644, bytes.len() as u64, 1),
                ),
                (
                    DiskKey::new(inode, ItemType::EXTENT_DATA, 0),
                    inline_extent(bytes),
                ),
            ]
        };
        let directory = |inode: u64| {
            vec![(
                DiskKey::new(inode, ItemType::INODE_ITEM, 0),
                inode_item(MODE_DIR | 0o755, 0, 1),
            )]
        };
        let only = |items: Vec<(DiskKey, Vec<u8>)>, kind: ItemType| -> Vec<(DiskKey, Vec<u8>)> {
            items
                .into_iter()
                .filter(|(key, _)| key.kind == kind)
                .collect()
        };
        let mut out = Vec::new();

        // An entry naming an inode the tree does not hold.
        out.push((
            "an entry naming a missing inode",
            a_filesystem_holding(root_entry(2, b"gone", 9999, DirEntryType::RegFile)),
            "holds no inode 9999",
        ));

        // An inode whose mode names no file type.
        let mut items = vec![(
            DiskKey::new(257, ItemType::INODE_ITEM, 0),
            inode_item(0o170_000 | 0o644, 0, 1),
        )];
        items.extend(root_entry(2, b"odd", 257, DirEntryType::RegFile));
        out.push((
            "an inode of no file type",
            a_filesystem_holding(items),
            "names no file type",
        ));

        // A name listed and not found, and a name found and not listed.
        let mut items = file(257, b"one");
        items.extend(only(
            root_entry(2, b"listed", 257, DirEntryType::RegFile),
            ItemType::DIR_INDEX,
        ));
        out.push((
            "a name the listing holds and a lookup does not find",
            a_filesystem_holding(items),
            LISTED_NOT_FOUND,
        ));
        let mut items = file(257, b"one");
        items.extend(only(
            root_entry(2, b"found", 257, DirEntryType::RegFile),
            ItemType::DIR_ITEM,
        ));
        out.push((
            "a name a lookup finds and the listing does not hold",
            a_filesystem_holding(items),
            FOUND_NOT_LISTED,
        ));

        // One name, naming one file where it is found and another where it is listed: a
        // listing shows the first file's length and a read by path returns the second's bytes.
        let mut items = file(257, b"short");
        items.extend(file(258, &[b'x'; 2000]));
        items.extend(only(
            root_entry(2, b"hello.txt", 257, DirEntryType::RegFile),
            ItemType::DIR_INDEX,
        ));
        items.extend(only(
            root_entry(2, b"hello.txt", 258, DirEntryType::RegFile),
            ItemType::DIR_ITEM,
        ));
        out.push((
            "a name naming two files",
            a_filesystem_holding(items),
            NAMES_TWO_THINGS,
        ));

        // A name listed twice.
        let mut items = file(257, b"one");
        items.extend(root_entry(2, b"twice", 257, DirEntryType::RegFile));
        items.extend(only(
            root_entry(3, b"twice", 257, DirEntryType::RegFile),
            ItemType::DIR_INDEX,
        ));
        out.push((
            "a name listed twice",
            a_filesystem_holding(items),
            "lists the name twice twice",
        ));

        // A name no directory can hold.
        let mut items = file(257, b"one");
        items.extend(root_entry(2, b"a/b", 257, DirEntryType::RegFile));
        out.push((
            "a name holding a separator",
            a_filesystem_holding(items),
            "is not a name a directory can hold",
        ));

        // A directory named by two entries.
        let mut items = directory(257);
        items.extend(root_entry(2, b"first", 257, DirEntryType::Dir));
        items.extend(root_entry(3, b"second", 257, DirEntryType::Dir));
        out.push((
            "a directory with two names",
            a_filesystem_holding(items),
            "reaches by another name as well",
        ));

        // An entry recording a type its inode is not.
        let mut items = file(257, b"one");
        items.extend(root_entry(2, b"mistyped", 257, DirEntryType::Dir));
        out.push((
            "an entry of another type than its inode",
            a_filesystem_holding(items),
            "records one file type",
        ));

        // An entry naming neither an inode nor a subvolume.
        out.push((
            "an entry naming a record of another kind",
            a_filesystem_holding(entry(
                ROOT_DIR,
                2,
                b"what",
                DiskKey::new(257, ItemType::DIR_ITEM, 0),
                DirEntryType::RegFile,
            )),
            "names neither an inode nor a subvolume",
        ));

        // An entry whose name runs past its item.
        let mut items = file(257, b"one");
        let mut cut = root_entry(2, b"cut-short", 257, DirEntryType::RegFile);
        for (_, data) in &mut cut {
            data.truncate(data.len() - 4);
        }
        items.extend(cut);
        out.push((
            "an entry whose name runs past its item",
            a_filesystem_holding(items),
            "btrfs_dir_item",
        ));

        // An extended attribute that does not frame.
        let mut items = file(257, b"one");
        items.extend(root_entry(2, b"attributed", 257, DirEntryType::RegFile));
        let mut attribute = crate::btrfs::forge::xattr_item(b"user.note", b"a value");
        attribute.truncate(attribute.len() - 3);
        items.push((
            DiskKey::new(257, ItemType::XATTR_ITEM, name_hash(b"user.note")),
            attribute,
        ));
        out.push((
            "an attribute that does not frame",
            a_filesystem_holding(items),
            "do not frame",
        ));

        // A file no entry names and whose inode records no name, with nothing to say it is being
        // deleted.
        out.push((
            "a file no name leads to",
            a_filesystem_holding(file(257, b"lost")),
            "records no name of itself",
        ));

        // A file one of whose extent records is gone, which reads as a hole.
        let mut items = vec![
            (
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 8192, 1),
            ),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
            ),
        ];
        items.extend(root_entry(2, b"short", 257, DirEntryType::RegFile));
        out.push((
            "a file missing an extent record",
            a_filesystem_holding(items),
            "counts 8192 bytes in extents, and its extent records hold 4096",
        ));

        // Extent records a read of the file refuses, or reads the wrong bytes through.
        for (what, records, says) in [
            (
                "an extent whose run leaves it",
                vec![(
                    0u64,
                    addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 4000, 4096),
                )],
                "leaves the extent it names",
            ),
            (
                "an extent of an undefined shape",
                vec![(0, addressed_extent(ExtentKind::Unknown(9), 0, 0, 0, 4096))],
                "a shape this reader does not define",
            ),
            (
                "an extent at an address nothing maps",
                vec![(
                    0,
                    addressed_extent(ExtentKind::Regular, 1 << 40, 4096, 0, 4096),
                )],
                "the chunk map does not cover",
            ),
            (
                "two extents over one run of the file",
                vec![
                    (
                        0,
                        addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
                    ),
                    (
                        2048,
                        addressed_extent(ExtentKind::Regular, DATA_AT, 4096, 0, 4096),
                    ),
                ],
                "begins inside the run",
            ),
        ] {
            let mut items = vec![(
                DiskKey::new(257, ItemType::INODE_ITEM, 0),
                inode_item(MODE_REG | 0o644, 4096, 1),
            )];
            for (at, record) in records {
                items.push((DiskKey::new(257, ItemType::EXTENT_DATA, at), record));
            }
            items.extend(root_entry(2, b"data", 257, DirEntryType::RegFile));
            out.push((what, a_filesystem_holding(items), says));
        }
        out
    }

    #[test]
    fn what_a_strict_read_refuses_a_scan_names_and_what_the_records_contradict_it_names_too() {
        // The scan and the read are two passes over the same records, and nothing but this
        // holds one to the other: for every filesystem here, a strict extraction that fails
        // implies a scan that is not clean. Most of them fail it; the ones that do not are the
        // ones a read cannot see from where it stands, a file no name leads to among them, and
        // the scan names those as well.
        let mut refused = 0;
        for (what, forge, says) in hostile_filesystems() {
            let read = read_strictly(&forge);
            let mut reader = Reader::open_with(
                forge.source(),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap_or_else(|e| panic!("{what}: {e}"));
            let report = reader.scan();
            refused += usize::from(read.is_err());
            assert!(
                !report.is_clean(),
                "{what}: the scan is clean, and a strict read says {read:?}"
            );
            assert!(
                report.anomalies().iter().any(|a| a.detail.contains(says)),
                "{what}: no finding says {says:?}: {:?}",
                report.anomalies()
            );
            // Every finding of this pass names the tree it is about.
            assert!(
                report
                    .anomalies()
                    .iter()
                    .all(|a| a.tree == Some(objectid::FS_TREE)),
                "{what}: {:?}",
                report.anomalies()
            );
        }
        assert!(
            refused >= 15,
            "{refused} of the filesystems here are ones a strict read refuses"
        );

        // And the control: the filesystems nothing is wrong with are read whole and scan
        // clean, so the pass finds what is there and nothing that is not.
        for forge in [Forge::populated(), a_filesystem_with_a_subvolume()] {
            assert!(read_strictly(&forge).expect("it reads") > 3);
            let mut reader = open(&forge);
            let report = reader.scan();
            assert!(report.is_clean(), "{:?}", report.anomalies());
            let with_data = reader.scan_with_data();
            assert!(with_data.is_clean(), "{:?}", with_data.anomalies());
        }
    }

    #[test]
    fn a_lenient_read_keeps_a_deviation_exactly_where_a_strict_one_stops() {
        // The account a lenient read keeps says what a strict read of the same things would
        // have stopped at, so it is empty where a strict read gets through the filesystem
        // whole, whatever a scan has to say of it, and it holds something wherever the lenient
        // read goes on and the strict one does not.
        let read = |forge: &Forge, policy| {
            let options = OpenOptions::new().policy(policy);
            let mut reader = Reader::open_with(forge.source(), &options)?;
            let root = reader.root()?;
            FsTree::list(&mut reader, &root).map_err(|e| ReadError::Io {
                kind: std::io::ErrorKind::Other,
                message: e.to_string(),
            })?;
            for entry in reader.walk()? {
                reader.xattrs(&entry.node)?;
                reader.read_data(&entry.node)?;
                if entry.node.is_symlink() {
                    reader.link_target(&entry.node)?;
                }
                if !entry.path.is_empty() {
                    reader.lookup_no_follow(&entry.path)?;
                }
            }
            Ok::<_, ReadError>(passed(&reader))
        };
        let mut log = Forge::populated();
        log.amend_superblock(0, |sb| sb.log_root = FS_TREE_AT);
        let mut long = Forge::populated();
        long.amend_superblock(0, |sb| {
            sb.total_bytes += 4096;
            sb.dev_item.total_bytes += 4096;
        });
        let mut filesystems: Vec<(&str, Forge)> = hostile_filesystems()
            .into_iter()
            .map(|(what, forge, _)| (what, forge))
            .collect();
        filesystems.extend([
            ("a sound filesystem", Forge::populated()),
            ("one with a subvolume", a_filesystem_with_a_subvolume()),
            ("one holding a log tree", log),
            ("one whose device is longer than its source", long),
            (
                "a file whose bytes decayed",
                a_filesystem_with_checksums(&[1; 4096], &[2; 4096]),
            ),
        ]);
        let (mut whole, mut gone_past, mut scanned_and_whole) = (0, 0, 0);
        for (what, forge) in filesystems {
            let strict = read(&forge, ReadPolicy::Strict);
            let lenient = read(&forge, ReadPolicy::Lenient);
            match (&strict, &lenient) {
                (Ok(kept), Ok(passed)) => {
                    assert!(kept.is_empty(), "{what}: a strict read keeps {kept:?}");
                    assert!(
                        passed.is_empty(),
                        "{what}: a strict read gets through it and a lenient one kept {passed:?}"
                    );
                    whole += 1;
                    scanned_and_whole += u32::from(!open_leniently(&forge).scan().is_clean());
                }
                (Err(refused), Ok(passed)) => {
                    assert!(
                        !passed.is_empty(),
                        "{what}: a strict read stops at {refused} and a lenient one kept nothing"
                    );
                    gone_past += 1;
                }
                (Err(_), Err(_)) => {}
                (Ok(_), Err(e)) => panic!("{what}: only a lenient read refuses it: {e}"),
            }
        }
        assert!(
            whole >= 3 && gone_past >= 9,
            "{whole} whole, {gone_past} gone past"
        );
        assert!(
            scanned_and_whole >= 1,
            "none of them is one a scan reports and a strict read gets through"
        );
    }

    #[test]
    fn a_name_listed_twice_is_refused_strictly_and_walked_once_leniently() {
        // The root lists `twice` at index 2 and again at index 3. A strict walk refuses the
        // second; a lenient one yields the path once, so no consumer is handed one path for
        // two entries.
        let forge = hostile("a name listed twice");
        assert_eq!(
            open(&forge)
                .read_dir(&open(&forge).root().unwrap())
                .unwrap()
                .iter()
                .filter(|e| e.name == b"twice")
                .count(),
            2,
            "the fixture lists the name twice"
        );
        assert!(matches!(
            open(&forge).walk(),
            Err(ReadError::RepeatedName { tree: objectid::FS_TREE, directory: ROOT_DIR, ref name })
                if name == b"twice"
        ));
        let mut lenient = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let paths: Vec<Vec<u8>> = lenient
            .walk()
            .expect("a lenient walk passes the repeat over")
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert_eq!(paths, [b"".to_vec(), b"/twice".to_vec()]);
    }

    #[test]
    fn a_name_whose_two_copies_disagree_is_refused_strictly_and_named_leniently() {
        // Every record here verifies and parses, a listing shows one file under the name and a
        // read by path returns another's bytes, so only the two copies of the entry held to
        // each other say anything is wrong. Each of the three ways a strict read reaches a name
        // refuses it: the walk, the listing and the lookup.
        let disagrees = |err: &ReadError| {
            matches!(err, ReadError::EntryCopies { tree: objectid::FS_TREE, directory: ROOT_DIR, fault, .. }
                if *fault == NAMES_TWO_THINGS)
        };
        let forge = hostile("a name naming two files");
        let mut strict = open(&forge);
        let root = strict.root().expect("the root");
        for refused in [
            strict.walk().err(),
            strict.read_dir(&root).err(),
            strict.lookup(b"/hello.txt").err(),
        ] {
            assert!(refused.as_ref().is_some_and(disagrees), "{refused:?}");
        }
        assert!(!strict.scan().is_clean());

        // A lenient read goes on with the copy it reads, and says so each time it meets one.
        let mut reader = open_leniently(&forge);
        let walked = reader.walk().expect("a lenient walk");
        assert_eq!(walked[1].path, b"/hello.txt");
        assert_eq!(walked[1].node.item.size, 5);
        assert_eq!(FsTree::passed_deviations(&reader).met(), 1);
        let found = reader.lookup(b"/hello.txt").expect("the name is found");
        assert_eq!(found.item.size, 2000);
        assert_eq!(FsTree::passed_deviations(&reader).met(), 2);
        assert!(
            passed(&reader)[0].contains("hello.txt"),
            "{:?}",
            passed(&reader)
        );

        // A name only one copy holds. The listing shows the one it holds, and a lookup of the
        // other finds it and is told the directory does not list it.
        let mut strict = open(&hostile(
            "a name the listing holds and a lookup does not find",
        ));
        assert!(matches!(
            strict.walk(),
            Err(ReadError::EntryCopies { fault, .. }) if fault == LISTED_NOT_FOUND
        ));
        let mut strict = open(&hostile(
            "a name a lookup finds and the listing does not hold",
        ));
        for refused in [strict.walk().err(), strict.lookup(b"/found").err()] {
            assert!(
                matches!(refused, Some(ReadError::EntryCopies { fault, .. }) if fault == FOUND_NOT_LISTED),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_lenient_read_finds_a_name_that_only_the_listing_holds() {
        let image = hostile("a name the listing holds and a lookup does not find");
        let mut strict = open(&image);
        assert!(matches!(
            strict.lookup(b"/listed"),
            Err(ReadError::NotFound { .. })
        ));
        let mut reader = open_leniently(&image);
        assert_eq!(reader.lookup(b"/listed").expect("listed").inode, 257);
        assert_eq!(FsTree::passed_deviations(&reader).met(), 1);
        assert!(passed(&reader)[0].contains(LISTED_NOT_FOUND));
        // A name neither copy holds is absent, and there is nothing to go past.
        assert!(matches!(
            reader.lookup(b"/none"),
            Err(ReadError::NotFound { .. })
        ));
        assert_eq!(FsTree::passed_deviations(&reader).met(), 1);
    }

    #[test]
    fn a_child_is_the_one_a_walk_gives_where_the_copies_of_an_entry_disagree() {
        for (named, name) in [
            (
                "a name the listing holds and a lookup does not find",
                "listed",
            ),
            (
                "a name a lookup finds and the listing does not hold",
                "found",
            ),
            ("a name naming two files", "hello.txt"),
        ] {
            let image = hostile(named);
            let walked = open_leniently(&image).walk().expect("a walk");
            let walked = walked
                .iter()
                .find(|entry| entry.path == format!("/{name}").as_bytes())
                .map(|entry| entry.node.inode);
            let mut reader = open_leniently(&image);
            let root = reader.root().expect("the root");
            let child = reader.child(&root, name.as_bytes()).expect("an answer");
            assert_eq!(child.map(|child| child.node.inode), walked, "{named}");
            assert_eq!(walked.is_some(), name != "found", "{named}");
            assert!(FsTree::passed_deviations(&reader).met() > 0, "{named}");
        }
    }

    /// The one of the hostile filesystems that is `named`.
    fn hostile(named: &str) -> Forge {
        let found = hostile_filesystems()
            .into_iter()
            .find(|(what, ..)| *what == named);
        found.expect("the fixture").1
    }

    #[test]
    fn a_scan_with_data_reports_each_file_whose_bytes_its_checksums_do_not_cover() {
        let bytes = [DATA_BYTE; 4096];
        let mut decayed = bytes;
        decayed[100] ^= 0xff;
        let forge = a_filesystem_with_checksums(&decayed, &bytes);
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("it opens");
        assert!(reader.scan().is_clean(), "a scan reads metadata");
        let report = reader.scan_with_data();
        let found: Vec<&Anomaly> = report.anomalies().iter().collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].category, found[0].severity, found[0].logical),
            (Category::Data, Severity::Integrity, Some(DATA_AT))
        );
        assert!(found[0].detail.contains("inode 257"), "{}", found[0].detail);

        // A file whose inode says its data is checksummed, with none recorded: a deviation
        // rather than damage, since nothing says the bytes are wrong.
        let items = a_file(
            b"data",
            MODE_REG | 0o644,
            8192,
            addressed_extent(ExtentKind::Regular, DATA_AT, 8192, 0, 8192),
        );
        let forge = a_checksummed_filesystem_holding(items, &[DATA_BYTE; 8192], &bytes);
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("it opens");
        let report = reader.scan_with_data();
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
        assert_eq!(report.anomalies()[0].severity, Severity::Conformance);
        assert_eq!(report.anomalies()[0].logical, Some(DATA_AT + 4096));
    }

    #[test]
    fn a_scan_reports_a_block_that_does_not_verify_rather_than_stopping_at_it() {
        // The difference between a scan and a read: a read stops where it cannot go on, and a
        // scan is what a caller asking "is anything wrong with this image" runs.
        let mut forge = Forge::populated();
        forge.break_checksum(FS_TREE_AT);
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("the superblock and the root tree are intact");
        let report = reader.scan();
        assert!(!report.is_clean());
        let damaged: Vec<&Anomaly> = report
            .anomalies()
            .iter()
            .filter(|a| a.severity == Severity::Integrity)
            .collect();
        assert_eq!(damaged.len(), 1, "{:?}", report.anomalies());
        assert_eq!(damaged[0].category, Category::Tree);
        assert_eq!(damaged[0].tree, Some(objectid::FS_TREE));
        // And a read of the same filesystem fails at that block, which is the other half of
        // the contract: what a scan reports, a read refuses.
        assert!(matches!(
            reader.lookup(b"/hello.txt"),
            Err(ReadError::BadChecksum { .. })
        ));
    }

    #[test]
    fn a_scan_reports_a_uuid_tree_that_disagrees_with_the_root_items() {
        // A subvolume's root item records its identifier and the UUID tree maps the identifier
        // back to the subvolume, and the pair can disagree while every block of both trees
        // verifies: no checksum covers the agreement, and a walk of either tree alone meets
        // nothing wrong. A lookup by identifier then misses, and the format's own tooling
        // rewrites the tree on the next writable mount — so the scan is where the disagreement
        // has to surface.
        const UUID_TREE_AT: u64 = FS_TREE_AT + 3 * NODE_SIZE as u64;
        let held = [0x44u8; 16];
        let mut item = root_item(FS_TREE_AT, 0, ROOT_DIR);
        let mut with_uuid = RootItem::read_from(&item).expect("the forge's root item reads back");
        with_uuid.uuid = held;
        with_uuid.write_to(&mut item);

        let mut forge = Forge::new();
        forge.block(
            FS_TREE_AT,
            &fs_tree(
                FS_TREE_AT,
                objectid::FS_TREE,
                vec![(
                    DiskKey::new(ROOT_DIR, ItemType::INODE_ITEM, 0),
                    inode_item(MODE_DIR | 0o755, 0, 1),
                )],
            ),
        );
        // The tree's one entry maps the null identifier to the subvolume, while the root item
        // records 0x44…44 — the two halves of one fact, filled from different sources.
        forge.block(
            UUID_TREE_AT,
            &leaf(
                UUID_TREE_AT,
                objectid::UUID_TREE,
                &[(
                    DiskKey::new(0, ItemType::UUID_SUBVOL, 0),
                    objectid::FS_TREE.to_le_bytes().to_vec(),
                )],
            ),
        );
        forge.root_leaf(&[
            (
                DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                item.clone(),
            ),
            (
                DiskKey::new(objectid::UUID_TREE, ItemType::ROOT_ITEM, 0),
                root_item(UUID_TREE_AT, 0, 0),
            ),
        ]);

        let mut reader = open(&forge);
        let report = reader.scan();
        let details: Vec<&str> = report
            .anomalies()
            .iter()
            .filter(|a| a.tree == Some(objectid::UUID_TREE))
            .map(|a| a.detail.as_str())
            .collect();
        assert_eq!(details.len(), 2, "{:?}", report.anomalies());
        assert!(
            details[0].contains("records a different identifier"),
            "{details:?}"
        );
        assert!(
            details[1].contains("no entry mapping it back"),
            "{details:?}"
        );
        // Both directions hold severity below refusal: the filesystem still reads.
        reader.root().expect("the root directory");

        // The same root item in the format's first form records no identifier at all, so it
        // has none for the tree's entry to disagree with and none the tree must map back.
        item.truncate(RootItem::LEGACY_SIZE);
        forge.root_leaf(&[
            (
                DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
                item,
            ),
            (
                DiskKey::new(objectid::UUID_TREE, ItemType::ROOT_ITEM, 0),
                root_item(UUID_TREE_AT, 0, 0),
            ),
        ]);
        let report = open(&forge).scan();
        assert!(report.is_clean(), "{:?}", report.anomalies());
    }

    #[test]
    fn a_filesystem_with_no_top_level_tree_is_refused_at_open() {
        // The root tree names every tree there is, so one with no record of the filesystem
        // tree is an image with nowhere for a path to start.
        let mut forge = Forge::new();
        forge.root_leaf(&[]);
        assert!(matches!(
            Reader::open(forge.source()),
            Err(ReadError::MissingTree { objectid: 5 })
        ));
    }

    #[test]
    fn a_whole_read_allocates_nothing_for_a_size_that_is_not_a_files() {
        // Under the default limits, which have no cap, so what is asked is what the kind of
        // node decides and not what a caller refused.
        let mut reader = open(&Forge::populated());
        let mut root = reader.root().expect("the root");
        root.item.size = u64::MAX;
        assert_eq!(reader.read_data(&root).expect("no contents"), b"");

        // A file's size is trusted as far as the allocator goes, and an answer that it has no
        // room is a failure of the read rather than of the process.
        let mut file = reader.lookup(b"/hello.txt").expect("the file");
        file.item.size = 1 << 60;
        assert!(matches!(
            reader.read_data(&file),
            Err(ReadError::Io {
                kind: std::io::ErrorKind::OutOfMemory,
                ..
            })
        ));
        // And one no buffer can be is the cap a buffer has.
        file.item.size = u64::MAX;
        assert!(matches!(
            reader.read_data(&file),
            Err(ReadError::FileTooLarge { cap, .. }) if cap == isize::MAX as u64
        ));
    }

    #[test]
    fn a_link_target_longer_than_any_path_is_refused_before_it_is_read() {
        let mut reader = open(&Forge::populated());
        let mut link = reader.lookup_no_follow(b"/link").expect("the link");
        assert!(link.is_symlink());
        for size in [MAX_PATH as u64 + 1, 1 << 60, u64::MAX] {
            link.item.size = size;
            assert!(
                matches!(
                    reader.link_target(&link),
                    Err(ReadError::FileTooLarge { size: s, cap, .. })
                        if s == size && cap == MAX_PATH as u64
                ),
                "{size}"
            );
        }
        // A target of a path's length is read. Here the bytes past the recorded ones are
        // zeros, which a strict read refuses as a NUL in the target and a lenient one takes the
        // target to end at.
        link.item.size = MAX_PATH as u64;
        assert!(matches!(
            reader.link_target(&link),
            Err(ReadError::BadLinkTarget { .. })
        ));
        let mut lenient = open_leniently(&Forge::populated());
        assert_eq!(
            lenient
                .link_target(&link)
                .expect("a target of any path's length"),
            b"hello.txt"
        );
    }

    #[test]
    fn a_link_target_holding_a_nul_is_refused_strictly_and_ends_there_leniently() {
        // No path holds a NUL, so a target holding one is one no host can make a link of: an
        // archive would carry it whole, and a directory would refuse it at the first NUL.
        let mut items = a_link(ROOT_DIR, 257, 2, b"inside", b"a\0b");
        items.extend(a_link(ROOT_DIR, 258, 3, b"leading", b"\0ab"));
        items.extend(a_link(ROOT_DIR, 259, 4, b"plain", b"ab"));
        let forge = a_filesystem_holding(items);
        let mut strict = open(&forge);
        let mut lenient = open_leniently(&forge);
        for (path, strictly, leniently) in [
            (&b"/inside"[..], None, Some(&b"a"[..])),
            (b"/leading", None, None),
            (b"/plain", Some(&b"ab"[..]), Some(&b"ab"[..])),
        ] {
            for (reader, wanted) in [(&mut strict, strictly), (&mut lenient, leniently)] {
                let link = reader.lookup_no_follow(path).expect("the link");
                match (reader.link_target(&link), wanted) {
                    (Ok(target), Some(wanted)) => assert_eq!(target, wanted),
                    (Err(ReadError::BadLinkTarget { inode, .. }), None) => {
                        assert_eq!(inode, link.inode);
                    }
                    (got, _) => panic!("{path:?}: {got:?}"),
                }
            }
        }
        assert_eq!(passed(&lenient).len(), 1, "{:?}", passed(&lenient));

        // A link with no target before its NUL is one no sink can write: a lenient walk goes
        // on past it and names it by its path, and hands out the rest.
        let mut walked = Vec::new();
        let mut lenient = open_leniently(&forge);
        FsTree::walk_tree::<TreeError, _>(&mut lenient, |_, entry| {
            walked.push(entry.path);
            Ok(())
        })
        .expect("a lenient walk");
        assert_eq!(walked, [&b""[..], b"/inside", b"/plain"]);
        assert!(
            passed(&lenient)
                .iter()
                .any(|said| said.starts_with("/leading: ") && said.contains("holds a NUL")),
            "{:?}",
            passed(&lenient)
        );
        let mut strict = open(&forge);
        assert!(FsTree::walk_tree::<TreeError, _>(&mut strict, |_, _| Ok(())).is_ok());
        let report = lenient.scan();
        let named: Vec<Option<u64>> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("holds a NUL"))
            .map(|a| a.tree)
            .collect();
        assert_eq!(named.len(), 2, "{:?}", report.anomalies());
    }

    #[test]
    fn a_link_target_is_held_to_a_paths_length_and_not_to_the_cap_on_files() {
        // The cap a caller sets is on the contents of files. A target is a name, bounded by
        // the longest path, and a cap below it does not stop a listing that reads one.
        let forge = Forge::populated();
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(4)),
        )
        .expect("a forged filesystem");
        let link = reader.lookup_no_follow(b"/link").expect("the link");
        assert_eq!(reader.link_target(&link).expect("its target"), b"hello.txt");
    }

    #[test]
    fn a_whole_file_read_is_held_to_the_cap_the_caller_set() {
        // A file's declared length is a number the image supplies and a hole reads back as
        // zeros, so a whole-file read of an inode claiming more than the image holds costs
        // exactly what the inode claims.
        let forge = Forge::populated();
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(4)),
        )
        .expect("a forged filesystem");
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert!(matches!(
            reader.read_data(&node),
            Err(ReadError::FileTooLarge {
                size: 6,
                cap: 4,
                ..
            })
        ));
        // Streaming is held to it as well: what the cap expresses is distrust of the declared
        // length, and a stream writes every byte that length claims as surely as a buffer
        // holds them. Nothing is written before the refusal.
        let mut out = Vec::new();
        assert!(matches!(
            reader.read_data_to(&node, &mut out),
            Err(ReadError::FileTooLarge {
                size: 6,
                cap: 4,
                ..
            })
        ));
        assert!(out.is_empty());
        // Under the cap the stream is the file.
        let mut reader = Reader::open_with(
            forge.source(),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(6)),
        )
        .expect("a forged filesystem");
        let node = reader.lookup(b"/hello.txt").expect("the file");
        assert_eq!(reader.read_data_to(&node, &mut out).expect("streaming"), 6);
    }

    // -- what a read costs ------------------------------------------------------------------
    //
    // These pin the shape of the reads a walk issues, not their count on one build: the count
    // moves with the tree, and the shape is the property.

    use crate::io::Counting;

    /// A filesystem whose trees have levels above their leaves: six thousand files in twenty
    /// directories, each small enough to be stored in the metadata.
    fn read_cost_image() -> Vec<u8> {
        use crate::source::{Metadata, TreeBuilder};

        let time = crate::Timestamp::from_secs(1_700_000_000);
        let mut tree = TreeBuilder::new();
        for d in 0..20u32 {
            tree = tree.directory(format!("/d{d}").into_bytes(), Metadata::new(0o755, time));
            for f in 0..300u32 {
                let len = ((d * 61 + f * 389) % 3000) as usize;
                tree = tree.file(
                    format!("/d{d}/f{f}").into_bytes(),
                    vec![(d + f) as u8; len],
                    Metadata::new(0o644, time),
                );
            }
        }
        crate::btrfs::format(
            tree,
            1 << 30,
            crate::btrfs::FormatOptions::new([0x11; 16], time),
        )
        .expect("a formattable tree")
        .into_bytes()
    }

    #[test]
    fn a_walk_reads_each_tree_block_once() {
        // A walk looks every entry up again under its inode, and each search passes through
        // the top of the tree it searches. With those held, every block the walk needs is
        // fetched once: each read is one block, and no block is asked for twice.
        let (source, reads) = Counting::new(read_cost_image());
        let mut reader = Reader::open(source).expect("this crate reads what it wrote");
        reads.borrow_mut().clear();
        let entries = reader.walk().expect("a walk");
        assert!(entries.len() > 6000, "the walk reached {}", entries.len());

        let mut blocks: Vec<u64> = reads
            .borrow()
            .iter()
            .map(|&(at, len)| {
                assert_eq!(len, 16384, "a read of {len} bytes at {at}");
                at
            })
            .collect();
        let read = blocks.len();
        blocks.sort_unstable();
        blocks.dedup();
        assert_eq!(blocks.len(), read, "a tree block was read twice");
    }

    #[test]
    fn a_search_reads_the_top_of_a_tree_once_rather_than_once_per_search() {
        // Every lookup descends from the root of the tree it searches, so without the cache
        // the upper levels are read and checksummed once per lookup. Measured over a walk and
        // a lookup of every seventh path, with no cache and with the default one. That a
        // larger cache never misses where a smaller one hits is the cache's own property, and
        // is held there.
        let bytes = read_cost_image();
        let reads_with = |capacity: Option<usize>| {
            let (source, reads) = Counting::new(bytes.clone());
            let mut reader = Reader::open(source).expect("this crate reads what it wrote");
            if let Some(capacity) = capacity {
                reader = reader.with_cache_capacity(capacity);
            }
            reads.borrow_mut().clear();
            let entries = reader.walk().expect("a walk");
            for entry in entries.iter().step_by(7) {
                reader
                    .lookup(&entry.path)
                    .expect("every path walked resolves");
            }
            reads.borrow().len()
        };
        let (none, held) = (reads_with(Some(0)), reads_with(None));
        assert!(
            held * 10 < none,
            "holding tree blocks cut {none} reads only to {held}"
        );
    }

    /// The filesystem tree's root in `image`, where each of its copies sits on the device, and
    /// the node size — what a gate damaging one copy of a mirrored block needs.
    fn mirrored_fs_root(image: &[u8]) -> (TreeRoot, Vec<u64>, usize) {
        use crate::btrfs::Volume;

        let mut volume = Volume::open(std::io::Cursor::new(image)).expect("healthy");
        let root = volume
            .tree_roots()
            .expect("the root tree")
            .into_iter()
            .find(|root| root.objectid == objectid::FS_TREE)
            .expect("a filesystem tree");
        let chunk = volume.chunk_map().chunk_at(root.bytenr).expect("mapped");
        let copies: Vec<u64> = chunk
            .copies
            .iter()
            .map(|&copy| copy + (root.bytenr - chunk.logical))
            .collect();
        assert_eq!(copies.len(), 2, "the block is mirrored");
        (root, copies, volume.node_size() as usize)
    }

    #[test]
    fn a_block_recording_another_tree_as_its_owner_is_held_to_by_policy_and_by_every_scan() {
        use crate::btrfs::Volume;
        use crate::btrfs::ondisk::{Header, checksum};
        use crate::{OpenOptions, ReadPolicy};

        let time = crate::Timestamp::from_secs(1_700_000_000);
        let tree = crate::source::TreeBuilder::new().file(
            "/f",
            vec![7; 5000],
            crate::source::Metadata::new(0o644, time),
        );
        let options = crate::btrfs::FormatOptions::new([0x11; 16], time);
        let healthy = crate::btrfs::format(tree, 128 << 20, options)
            .expect("a formattable tree")
            .into_bytes();
        let mut volume = Volume::open(std::io::Cursor::new(&healthy[..])).expect("healthy");
        let node = volume.node_size() as usize;
        let roots = volume.tree_roots().expect("the root tree");
        // `bytes` with `owner` as the owner every copy of the block at the top of `root` records.
        let owned_by = |bytes: &mut [u8], root: TreeRoot, owner: u64| {
            let chunk = volume.chunk_map().chunk_at(root.bytenr).expect("mapped");
            for &copy in &chunk.copies {
                let at = (copy + (root.bytenr - chunk.logical)) as usize;
                let block = &mut bytes[at..at + node];
                let mut header = Header::read_from(block).expect("a header");
                header.owner = owner;
                header.write_to(block);
                let digest = checksum(block);
                block[..4].copy_from_slice(&digest.to_le_bytes());
            }
        };
        fn open(
            bytes: &[u8],
            policy: ReadPolicy,
        ) -> Result<Reader<std::io::Cursor<&[u8]>>, ReadError> {
            Reader::open_with(
                std::io::Cursor::new(bytes),
                &OpenOptions::new().policy(policy),
            )
        }
        let expected = open(&healthy, ReadPolicy::Strict)
            .expect("healthy")
            .walk()
            .expect("a walk");
        let found = |report: &ScanReport, logical: u64| {
            report
                .anomalies()
                .iter()
                .filter(|a| a.logical == Some(logical) && a.detail.contains("as its owner"))
                .count()
        };

        let mut bytes = healthy.clone();
        let mut held = 0;
        for &root in &roots {
            // Recording its own tree is how the block was written.
            owned_by(&mut bytes, root, root.objectid);
            assert!(bytes == healthy, "{}", tree_name(root.objectid));
            // Any other tree's number will do, so long as it is not this one's.
            let owner = if root.objectid == objectid::CSUM_TREE {
                objectid::EXTENT_TREE
            } else {
                objectid::CSUM_TREE
            };
            owned_by(&mut bytes, root, owner);
            let name = tree_name(root.objectid);
            let strict = open(&bytes, ReadPolicy::Strict);
            let mut lenient = open(&bytes, ReadPolicy::Lenient).expect("read and reported");
            assert_eq!(lenient.walk().expect("a walk"), expected, "{name}");
            let shared = [objectid::FS_TREE, objectid::DATA_RELOC_TREE];
            if shared.contains(&root.objectid) {
                // A subvolume's tree may hold a block its snapshot shares with it.
                let mut strict = strict.expect("a subvolume's tree");
                assert_eq!(strict.walk().expect("a walk"), expected, "{name}");
                assert_eq!(found(&strict.scan(), root.bytenr), 0, "{name}");
                assert_eq!(found(&lenient.scan(), root.bytenr), 0, "{name}");
                owned_by(&mut bytes, root, root.objectid);
                continue;
            }
            held += 1;
            assert_eq!(found(&lenient.scan(), root.bytenr), 1, "{name}");
            let refused = |e: &ReadError| {
                matches!(e, ReadError::BadTreeBlock { logical, .. } if *logical == root.bytenr)
                    && e.to_string().contains("as its owner")
            };
            // A tree the open reads refuses the open, and any other the walk of it.
            match strict {
                Err(e) => assert!(refused(&e), "{name}: {e}"),
                Ok(mut reader) => {
                    let walked = reader.volume.tree(root).count_items();
                    assert!(walked.as_ref().is_err_and(refused), "{name}: {walked:?}");
                    let report = reader.scan();
                    assert!(
                        report
                            .anomalies()
                            .iter()
                            .any(|a| a.tree == Some(root.objectid)
                                && a.detail.contains("as its owner")),
                        "{name}: {:?}",
                        report.anomalies()
                    );
                }
            }
            owned_by(&mut bytes, root, root.objectid);
        }
        assert_eq!(held, 8, "every tree of the format's own this image has");
    }

    #[test]
    fn a_tree_block_whose_first_copy_is_from_another_transaction_is_read_through_the_second() {
        use crate::btrfs::ondisk::{Header, checksum};
        use crate::{OpenOptions, ReadPolicy};

        // A copy left from an earlier transaction verifies in every respect but the
        // generation, so that is what tells the stale copy from the live one — and a lenient
        // read that recovers through a mirror has to judge it by that too.
        let healthy = read_cost_image();
        let (root, copies, node) = mirrored_fs_root(&healthy);
        let (logical, generation) = (root.bytenr, root.generation);
        let stale = |bytes: &mut Vec<u8>, copy: u64| {
            let block = &mut bytes[copy as usize..copy as usize + node];
            let mut header = Header::read_from(block).expect("a header");
            header.generation = generation + 1;
            header.write_to(block);
            let digest = checksum(block);
            block[..4].copy_from_slice(&digest.to_le_bytes());
        };
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let expected = Reader::open(std::io::Cursor::new(healthy.clone()))
            .expect("healthy")
            .walk()
            .expect("a walk");

        let mut first = healthy.clone();
        stale(&mut first, copies[0]);
        let mut strict = Reader::open(std::io::Cursor::new(first.clone())).expect("it opens");
        assert!(matches!(
            strict.walk(),
            Err(ReadError::WrongGeneration { logical: at, .. }) if at == logical
        ));
        let mut reader =
            Reader::open_with(std::io::Cursor::new(first), &lenient).expect("it opens");
        assert_eq!(
            reader.walk().expect("read through the second copy"),
            expected
        );
        let report = reader.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|anomaly| anomaly.logical == Some(logical)
                    && anomaly.detail.contains("read through copy 1")),
            "{:?}",
            report.anomalies()
        );

        let mut both = healthy;
        stale(&mut both, copies[0]);
        stale(&mut both, copies[1]);
        let mut reader = Reader::open_with(std::io::Cursor::new(both), &lenient).expect("it opens");
        assert!(matches!(
            reader.walk(),
            Err(ReadError::WrongGeneration { logical: at, .. }) if at == logical
        ));
    }

    #[test]
    fn a_tree_block_with_a_damaged_first_copy_is_read_through_the_second_leniently() {
        use crate::{OpenOptions, ReadPolicy};

        // The filesystem tree's root, in a block group whose metadata is mirrored by default.
        let healthy = read_cost_image();
        let (root, copies, _) = mirrored_fs_root(&healthy);
        let logical = root.bytenr;
        let damage = |bytes: &mut Vec<u8>, copy: u64| bytes[copy as usize + 200] ^= 0xff;
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let expected = Reader::open(std::io::Cursor::new(healthy.clone()))
            .expect("healthy")
            .walk()
            .expect("a walk");

        let mut first = healthy.clone();
        damage(&mut first, copies[0]);
        // A strict read takes the first copy and refuses the block.
        let mut strict = Reader::open(std::io::Cursor::new(first.clone())).expect("it opens");
        assert!(matches!(
            strict.walk(),
            Err(ReadError::BadChecksum { at, .. }) if at == logical
        ));
        // A lenient one reads it through the second, and the scan names it.
        let mut reader =
            Reader::open_with(std::io::Cursor::new(first), &lenient).expect("it opens");
        assert_eq!(
            reader.walk().expect("read through the second copy"),
            expected
        );
        let report = reader.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|anomaly| anomaly.logical == Some(logical))
            .collect();
        assert_eq!(named.len(), 1, "{:?}", report.anomalies());
        assert_eq!(named[0].category, Category::Tree);
        assert!(
            named[0].detail.contains("read through copy 1"),
            "{:?}",
            named[0]
        );

        // With both copies damaged there is nothing to read it through.
        let mut both = healthy;
        damage(&mut both, copies[0]);
        damage(&mut both, copies[1]);
        let mut reader = Reader::open_with(std::io::Cursor::new(both), &lenient).expect("it opens");
        assert!(matches!(
            reader.walk(),
            Err(ReadError::BadChecksum { at, .. }) if at == logical
        ));
    }

    #[test]
    fn every_entry_reached_through_a_block_read_from_its_second_copy_is_reached_past_it() {
        use crate::{OpenOptions, ReadPolicy};

        // The filesystem tree's root is read to resolve every entry below it, and is held in
        // the cache after the first.
        let mut image = read_cost_image();
        let (_, copies, _) = mirrored_fs_root(&image);
        image[copies[0] as usize + 200] ^= 0xff;
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut reader =
            Reader::open_with(std::io::Cursor::new(image), &lenient).expect("it opens");
        let (mut entries, mut past) = (0usize, Vec::new());
        crate::tree::walk_contents(&mut reader, |_, entry, reached| -> Result<(), TreeError> {
            entries += 1;
            if !reached {
                past.push(entry.path);
            }
            Ok(())
        })
        .expect("read through the second copy");
        assert_eq!(entries, 1 + 20 + 20 * 300);
        assert!(past.is_empty(), "reached clean: {past:?}");
        assert_eq!(reader.passed_deviations().findings().len(), 1);
    }

    #[test]
    fn a_tree_block_whose_first_copy_lies_past_the_sources_end_is_read_through_the_second() {
        use crate::btrfs::Volume;
        use crate::btrfs::ondisk::{Chunk, Header, Item, Stripe};
        use crate::{OpenOptions, ReadPolicy};

        // A device cut short loses whatever lay past the cut, and a mirrored block group's two
        // copies are at two places: where the first lies past the cut and the second before
        // it, the block is still there to read. The writer puts a chunk's first stripe before
        // its second, so the fixture names them the other way round in the chunk tree — both
        // stripes hold the same bytes, so that alone changes nothing a read returns — and then
        // ends the image where the stripe now named first begins.
        let healthy = read_cost_image();
        let expected = Reader::open(std::io::Cursor::new(healthy.clone()))
            .expect("healthy")
            .walk()
            .expect("a walk");
        let (root, _, node) = mirrored_fs_root(&healthy);
        let (metadata, chunk_tree, leaf_copies) = {
            let volume = Volume::open(std::io::Cursor::new(&healthy[..])).expect("healthy");
            let metadata = volume
                .chunk_map()
                .chunk_at(root.bytenr)
                .expect("mapped")
                .clone();
            let chunk_tree = volume.chunk_tree();
            assert_eq!(chunk_tree.level, 0, "the chunk tree is one leaf");
            let holder = volume
                .chunk_map()
                .chunk_at(chunk_tree.bytenr)
                .expect("mapped");
            let copies: Vec<u64> = holder
                .copies
                .iter()
                .map(|&copy| copy + (chunk_tree.bytenr - holder.logical))
                .collect();
            (metadata, chunk_tree, copies)
        };
        assert!(metadata.copies[0] < metadata.copies[1]);

        let mut swapped = healthy.clone();
        let mut leaf = swapped[leaf_copies[0] as usize..][..node].to_vec();
        let items = Header::read_from(&leaf).expect("a header").nritems as usize;
        let mut rewrote = false;
        for index in 0..items {
            let at = Header::SIZE + index * Item::SIZE;
            let item = Item::read_from(&leaf[at..]).expect("an item");
            if item.key.kind != ItemType::CHUNK_ITEM || item.key.offset != metadata.logical {
                continue;
            }
            let data = Header::SIZE + item.offset as usize;
            let (first, second) = (
                data + Chunk::SIZE + 8,
                data + Chunk::SIZE + Stripe::SIZE + 8,
            );
            let mut held = [0u8; 8];
            held.copy_from_slice(&leaf[first..first + 8]);
            leaf.copy_within(second..second + 8, first);
            leaf[second..second + 8].copy_from_slice(&held);
            rewrote = true;
        }
        assert!(rewrote, "the chunk tree names the metadata chunk");
        crate::btrfs::ondisk::ChecksumType::Crc32c.seal(&mut leaf);
        for &copy in &leaf_copies {
            swapped[copy as usize..][..node].copy_from_slice(&leaf);
        }
        let _ = chunk_tree;

        // The fixture is what it claims: the stripes are named the other way round, and the
        // whole image still reads strictly as the healthy one does.
        let mut whole = Reader::open(std::io::Cursor::new(swapped.clone())).expect("it opens");
        let renamed = whole
            .volume()
            .chunk_map()
            .chunk_at(root.bytenr)
            .expect("mapped")
            .copies
            .clone();
        assert_eq!(renamed, vec![metadata.copies[1], metadata.copies[0]]);
        assert_eq!(whole.walk().expect("a strict walk"), expected);

        // Cut where the stripe now named first begins: every metadata block's first copy is
        // past the end of the source, and every second copy is whole.
        swapped.truncate(metadata.copies[1] as usize);
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        assert!(
            Reader::open(std::io::Cursor::new(swapped.clone()))
                .and_then(|mut reader| reader.walk())
                .is_err(),
            "a strict read takes the first copy, which is not there"
        );
        let mut reader =
            Reader::open_with(std::io::Cursor::new(swapped), &lenient).expect("it opens");
        assert_eq!(
            reader.walk().expect("read through the second copy"),
            expected
        );
        let report = reader.scan();
        assert!(
            report.anomalies().iter().any(|anomaly| {
                anomaly.logical == Some(root.bytenr)
                    && anomaly.detail.contains("read through copy 1")
            }),
            "{:?}",
            report.anomalies()
        );
    }
}
