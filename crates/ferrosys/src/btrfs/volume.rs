//! Opening a btrfs and reaching its trees: the superblock and its copies, the chunk map built
//! through the bootstrap, and every tree block fetched and verified through that one map.
//!
//! This is the layer the filesystem view stands on. It knows about addresses, blocks, and
//! trees, and nothing about files: what an item *means* is decided by whoever asked for it.
//!
//! # What opening does, in order
//!
//! 1. Read every superblock location the source reaches, and judge each one — is it there, is
//!    it a superblock, does its checksum cover it, and does it agree about where it lives.
//! 2. Choose the copy at the highest generation, which is the filesystem's own rule for which
//!    of them is live. Where the primary verifies, only copies of its filesystem inside its
//!    device compete.
//! 3. Refuse what cannot be read at all: a filesystem spanning several devices, a checksum
//!    algorithm the format does not define, a feature bit this crate does not implement, a
//!    geometry the format does not define.
//! 4. Judge the copies that were *not* chosen against the device's own length and against the
//!    chosen one, so a missing or stale one, or one at the live generation that is not a copy
//!    of the live record, is reported rather than passed over.
//! 5. Load the bootstrap array, translate the chunk root through it, and read the chunk tree —
//!    which completes the map every read above this point goes through.
//!
//! # An earlier root
//!
//! The superblock keeps a ring of four [backup roots](ondisk::RootBackup), each the roots of
//! the trees as one of the last transactions left them. [`Volume::open_at`] with
//! [`RootChoice::Generation`] reads the filesystem through one of them, in step 5: the root tree
//! and the chunk tree are the record's, and every other tree is the one that root tree names.
//! Blocks a later transaction freed can have been written again since, and each such block is
//! one whose header records a newer transaction than the pointer to it, which every read of a
//! tree block checks.
//!
//! This module does I/O.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, OnceLock};

use crate::bad_ranges::{BadRange, Listed};
use crate::cache::BlockCache;
use crate::compress::Algorithm;
use crate::finding::{Deviation as _, PassedDeviations, Severity};
use crate::io::{Bounded, io_error, offset_of, read_exact_at, read_exact_into};
use crate::unreached::LostSaid;
use crate::{Limits, OpenOptions, ReadPolicy, Threads};

use super::ChunkMap;
use super::btree::Tree;
use super::ondisk::{
    self, ChecksumType, Chunk, DiskKey, Header, IncompatFlags, ItemType, MAX_BLOCK_SIZE, MAX_LEVEL,
    MIN_BLOCK_SIZE, MIRRORS, ParseError, RootBackup, RootItem, SUPER_INFO_SIZE, SuperBlock,
    holds_mirror, objectid,
};
use super::scan::{Anomaly, Category, mirror_anomaly, owner_anomaly, tree_name};

/// Every `incompat` bit this crate understands well enough to read a filesystem carrying it.
///
/// A bit outside this set is a hard refusal by name, which is what the word means: the format
/// is telling a reader in advance that it will not understand what follows. The list is short
/// on purpose and grows with the code that earns each entry.
///
/// `MIXED_BACKREF`, `BIG_METADATA`, `EXTENDED_IREF`, `SKINNY_METADATA` and `NO_HOLES` are the
/// five the pinned baseline sets with no options at all. `DEFAULT_SUBVOL` and `METADATA_UUID`
/// change which subvolume is mounted and which id a tree block carries, both of which this
/// layer already reads.
///
/// **Two of the entries depend on what this build carries**, and that is the one place this
/// list is not fixed. A filesystem that sets a compression bit says some extent of it is
/// stored that way, so whether it can be read at all is whether this build has the decoder —
/// which makes each bit exactly as supported as its Cargo feature, `lzo` and `zstd`. The
/// remaining algorithm sets no bit, because every reader of this format has always understood
/// it, so a filesystem using it opens either way and it is the *file* that cannot be read
/// without the decoder.
pub const SUPPORTED_INCOMPAT: IncompatFlags = IncompatFlags::from_bits(
    IncompatFlags::MIXED_BACKREF.bits()
        | IncompatFlags::DEFAULT_SUBVOL.bits()
        | IncompatFlags::BIG_METADATA.bits()
        | IncompatFlags::EXTENDED_IREF.bits()
        | IncompatFlags::SKINNY_METADATA.bits()
        | IncompatFlags::NO_HOLES.bits()
        | IncompatFlags::METADATA_UUID.bits()
        | decodable_compression_bits(),
);

/// The `incompat` bits that say an extent is compressed, each with the algorithm it names.
const COMPRESSION_BITS: [(IncompatFlags, Algorithm); 2] = [
    (IncompatFlags::COMPRESS_LZO, Algorithm::Lzo),
    (IncompatFlags::COMPRESS_ZSTD, Algorithm::Zstd),
];

/// The [`COMPRESSION_BITS`] whose decoder this build carries.
const fn decodable_compression_bits() -> u64 {
    let mut bits = 0;
    let mut i = 0;
    while i < COMPRESSION_BITS.len() {
        let (flag, algorithm) = COMPRESSION_BITS[i];
        if algorithm.available() {
            bits |= flag.bits();
        }
        i += 1;
    }
    bits
}

/// What a refusal of `incompat` bits adds for each one that names a compression algorithm: the
/// feature that compiles its decoder. A build refuses such a bit only for want of that.
struct DecodersFor(u64);

impl std::fmt::Display for DecodersFor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (flag, algorithm) in COMPRESSION_BITS {
            if self.0 & flag.bits() != 0 {
                write!(f, "{}", crate::compress::CompiledBy(Some(algorithm)))?;
            }
        }
        Ok(())
    }
}

/// What was found at one of the three superblock locations.
///
/// Every copy is judged whether or not it is the one used, because a filesystem whose copies
/// disagree is a filesystem something went wrong on — and the account of *how* they disagree
/// is what a caller needs to tell a torn write from an image carved out at the wrong offset.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Mirror {
    /// The device is not long enough to hold this copy, so the format wrote none. Not a
    /// fault: the rule is every copy the device has room for, and a small filesystem has room
    /// for one or two.
    OutsideDevice,
    /// The device's own recorded length reaches this copy and the source does not, so the
    /// image in hand is shorter than the filesystem it holds.
    Truncated,
    /// The bytes are readable and are not a superblock.
    Absent,
    /// A superblock whose checksum does not cover it.
    Damaged,
    /// A superblock naming a checksum algorithm the format does not define, so whether its
    /// checksum covers it is not something to be computed.
    Unverifiable {
        /// The on-disk value.
        csum_type: u16,
    },
    /// A superblock that records a different location as its own, which is what an image
    /// carved out of a disk at the wrong offset looks like — the checksum still verifies,
    /// because the address it disagrees about is inside what the checksum covers.
    Misplaced {
        /// The location the copy believes it lives at.
        bytenr: u64,
    },
    /// A superblock, at the transaction it records.
    Present {
        /// The transaction that wrote it. The highest across the copies is the live one.
        generation: u64,
    },
    /// A superblock at the live transaction that is not a copy of the live one: outside its
    /// checksum and the location it records as its own, its bytes differ.
    ///
    /// Every copy a transaction writes is the same record but for those two fields, so one
    /// that differs anywhere else at the same generation describes another filesystem, or
    /// this one inconsistently — a checksum that covers it says only that it is intact.
    ///
    /// The log tree is the one other field copies of a transaction differ in. A Linux driver
    /// making a file's writes durable between two transactions records the log that holds them
    /// in the first copy alone (observed), so a later copy that records no log beside a first
    /// that does is [`Present`](Self::Present).
    Diverged {
        /// The transaction it records, which is the live one.
        generation: u64,
    },
    /// A superblock of another filesystem: its filesystem identifier is not the primary
    /// copy's. A filesystem written over the start of a device that held another leaves that
    /// one's copies wherever the new one wrote none of its own, at a generation of its own.
    Foreign,
    /// A superblock newer than the one the filesystem is read through, whose chunk tree or
    /// root tree could not be read. A lenient read passes over such a copy for the next
    /// newest, whose trees it can reach, and records the copy as this.
    Unreadable {
        /// The transaction the copy records.
        generation: u64,
    },
}

impl Mirror {
    /// What is wrong with a copy in this state, and how it is graded, where the live copy is at
    /// generation `live`: what a strict open refuses it for and what a scan says of it.
    ///
    /// Nothing is wrong with the live copy, nor with one the device has no room for, which was
    /// never written.
    pub(super) fn fault(self, live: u64) -> Option<(Severity, &'static str)> {
        match self {
            Mirror::OutsideDevice => None,
            Mirror::Present { generation } if generation == live => None,
            Mirror::Present { .. } => Some((
                Severity::Conformance,
                "a copy of the superblock is behind the live one",
            )),
            Mirror::Truncated => Some((
                Severity::Structural,
                "the source is shorter than the device it describes, so this copy is not in it",
            )),
            Mirror::Absent => Some((
                Severity::Integrity,
                "a copy of the superblock the device has room for is missing",
            )),
            Mirror::Damaged => Some((
                Severity::Integrity,
                "a copy of the superblock fails its own checksum",
            )),
            Mirror::Unverifiable { .. } => Some((
                Severity::Integrity,
                "a copy of the superblock names a checksum algorithm the format does not define",
            )),
            Mirror::Misplaced { .. } => Some((
                Severity::Integrity,
                "a copy of the superblock records another place as its own, which is what an image \
                 carved out of a disk at the wrong offset looks like",
            )),
            Mirror::Diverged { .. } => Some((
                Severity::Integrity,
                "a copy of the superblock at the live generation differs from the live one outside \
                 its checksum and its own location, so it is not a copy of it",
            )),
            Mirror::Foreign => Some((
                Severity::Integrity,
                "a copy of the superblock the device has room for belongs to another filesystem",
            )),
            Mirror::Unreadable { .. } => Some((
                Severity::Integrity,
                "a copy of the superblock is newer than the one the filesystem was read through, \
                 and the trees it names cannot be read",
            )),
        }
    }

    /// The transaction this copy of the filesystem records, or [`None`] where the location
    /// holds no copy of it whose record can be relied on.
    #[must_use]
    pub const fn generation(self) -> Option<u64> {
        match self {
            Mirror::Present { generation }
            | Mirror::Diverged { generation }
            | Mirror::Unreadable { generation } => Some(generation),
            Mirror::OutsideDevice
            | Mirror::Truncated
            | Mirror::Absent
            | Mirror::Damaged
            | Mirror::Unverifiable { .. }
            | Mirror::Misplaced { .. }
            | Mirror::Foreign => None,
        }
    }
}

/// Which of the root trees a superblock names the filesystem is read through.
///
/// A superblock names the root tree of its own transaction and keeps, in its ring of
/// [backup roots](ondisk::RootBackup), the roots of the transactions before it. A mount reads
/// the first. The others are earlier states of the filesystem, as far as their blocks still hold
/// what those transactions wrote.
///
/// ```
/// # use ferrosys::ReadPolicy;
/// # use ferrosys::OpenOptions;
/// # use ferrosys::btrfs::RootChoice;
/// // The filesystem as transaction 41 left it, read leniently: a strict open refuses an
/// // earlier state than the one a mount reads.
/// let options = OpenOptions::new().policy(ReadPolicy::Lenient);
/// let choice = RootChoice::Generation(41);
/// # let _ = (options, choice);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum RootChoice {
    /// The root tree the superblock names as its own: what a mount reads.
    #[default]
    AsMounted,
    /// The root tree as the transaction of this generation left it.
    ///
    /// The superblock's own generation is the read a mount gives. An earlier one is read by the
    /// backup root the superblock keeps of it, where it keeps one: a strict open refuses it as
    /// [`ReadError::EarlierRoot`], and a lenient one reads it and keeps that among the
    /// deviations it read past. A generation the superblock keeps no root of is
    /// [`ReadError::NoSuchGeneration`] under either policy.
    Generation(u64),
}

/// One record of the superblock's ring of backup roots that names a root tree, and whether the
/// top block of that tree reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct BackupRoot {
    /// Which of the ring's records it is, counted from zero.
    pub slot: usize,
    /// The record.
    pub backup: RootBackup,
    /// Whether the record is the superblock's own transaction: the state a mount reads.
    pub live: bool,
    /// Whether the top block of the root tree it names reads at the generation it records,
    /// through the address space the volume is open with.
    pub reads: bool,
}

/// Where one tree begins, and which tree it is.
///
/// The superblock supplies two of these directly and the root tree supplies the rest, so this
/// is the one currency in which a tree is named however it was found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TreeRoot {
    /// Which tree — one of [`objectid`]'s named values, or a subvolume's own id.
    pub objectid: u64,
    /// The logical address of the tree's top block.
    pub bytenr: u64,
    /// The height of that block, zero where the whole tree is one leaf.
    pub level: u8,
    /// The transaction that wrote it.
    pub generation: u64,
}

/// A btrfs image opened over a seekable source: its superblock, its address space, and its
/// trees.
///
/// This is the layer below a filesystem view. It hands back tree blocks, verified, at logical
/// addresses — which is what every part of a btrfs is addressed by, files included.
///
/// ```no_run
/// use ferrosys::btrfs::{Volume, ondisk::objectid};
///
/// let mut volume = Volume::open(std::fs::File::open("root.img")?)?;
/// // Every tree the filesystem has, found through the root tree.
/// for root in volume.tree_roots()? {
///     let items = volume.tree(root).count_items()?;
///     println!("{:>16}: {items} items", objectid::name(root.objectid).unwrap_or("subvolume"));
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Volume<R> {
    /// The source, ending where the caller's region does.
    src: Bounded<R>,
    base: u64,
    policy: ReadPolicy,
    limits: Limits,
    /// The most threads the sectors of a file are digested on at once.
    threads: Threads,
    /// Boxed, because it is not a header — it is 4096 bytes, two kibibytes of which are the
    /// bootstrap chunk array. Held by value it would make every reader of this family an
    /// order of magnitude larger than every other family's, and the enum that holds one of
    /// each is as large as its largest variant.
    superblock: Box<SuperBlock>,
    /// The algorithm the superblock verified in.
    checksum: ChecksumType,
    mirrors: [Mirror; MIRRORS.len()],
    chunks: ChunkMap,
    /// Tree blocks already read and verified. See [`TREE_CACHE_BYTES`].
    cache: BlockCache<TreeBlock>,
    /// Tree blocks read through a later copy. See [`read_through`](Self::read_through).
    read_through: BTreeMap<u64, ReadThrough>,
    /// Tree blocks recording another tree as their owner, under a lenient read. See
    /// [`owned_by_another`](Self::owned_by_another).
    owned_by_another: BTreeMap<u64, u64>,
    /// Chunks the chunk tree maps differently from the bootstrap array, under a lenient read.
    /// See [`bootstrap_conflicts`](Self::bootstrap_conflicts).
    bootstrap_conflicts: Vec<u64>,
    /// The deviations the reads of this volume met and went on past. See
    /// [`passed_deviations`](Self::passed_deviations).
    passed: PassedDeviations,
    /// How many times a walk has gone on past a block that does not read. See
    /// [`pass_lost`](Self::pass_lost).
    lost_passed: u64,
    /// What few reads of a volume need. See [`Aside`].
    aside: Box<Aside>,
    /// The bytes of the source that are not the medium's own, by the caller's list.
    listed: Listed,
    /// Whether the records a read rests on are held to that list. See
    /// [`ask`](Self::ask).
    asks: bool,
    /// The listed bytes under the tree block that was refused last, where every copy of it was.
    /// See [`take_refused`](Self::take_refused).
    refused: Vec<BadRange>,
    /// The bytes the source holds from `base` on, measured at open through the caller's
    /// region. See [`source_bytes`](Self::source_bytes).
    source_bytes: u64,
}

/// What a volume keeps for the reads few of its callers make, behind one pointer: every
/// family's reader shares one enum, and a sound filesystem read as it is mounted has none of
/// this.
#[derive(Default)]
struct Aside {
    /// Which blocks a walk has gone on past.
    lost: LostSaid,
    /// The backup root the filesystem is read through, where an earlier one than the
    /// superblock's own was chosen. See [`Volume::earlier_root`].
    earlier: Option<RootBackup>,
    /// What the read keeps of the address space being the superblock's chunk tree's, where an
    /// earlier root is read and the chunk tree its record names does not read.
    chunks_as_mounted: Option<Anomaly>,
}

/// A tree block whose first copy failed its checks and which a lenient read took from a later
/// one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct ReadThrough {
    /// The copy it was read through, counted from zero in the chunk's stripe order.
    pub(super) copy: usize,
    /// The copy that was asked first, counted the same way.
    pub(super) failed: usize,
    /// What that one failed.
    pub(super) fault: String,
}

/// Whether superblock copy `index`, found as `state`, is what it is because its bytes are in the
/// ranges the caller gave: a copy that is there and is not a sound one of the live record. One that
/// the source ends before is in no range, and one passed over because what it names does not read
/// was itself sound.
fn of_listed_bytes(listed: &Listed, index: usize, state: Mirror) -> bool {
    let faulted = !matches!(
        state,
        Mirror::OutsideDevice | Mirror::Truncated | Mirror::Unreadable { .. }
    );
    let place = listed.within(MIRRORS[index], SUPER_INFO_SIZE as u64);
    faulted && place.into_iter().next().is_some()
}

impl ReadThrough {
    /// The tree block at `logical`, read this way, as a deviation.
    pub(super) fn anomaly(&self, logical: u64) -> Anomaly {
        Anomaly {
            category: Category::Tree,
            severity: Severity::Integrity,
            tree: None,
            logical: Some(logical),
            detail: format!(
                "{} of this tree block failed its checks ({}), and it was read through copy {}",
                match self.failed {
                    0 => "the first copy".to_string(),
                    failed => format!("copy {failed}"),
                },
                self.fault,
                self.copy
            ),
        }
    }
}

impl<R: Read + Seek> Volume<R> {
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
    /// # Errors
    ///
    /// [`ReadError::NotBtrfs`] where no location carries a superblock at all, and one of the
    /// refusals in [`ReadError`] where a filesystem is there and cannot be read: a checksum
    /// that does not cover its superblock, a feature bit nothing here implements, a
    /// multi-device filesystem this image is one device of, a geometry the format does not
    /// define, or a chunk tree that does not describe an address space.
    ///
    /// Under [`ReadPolicy::Strict`] a copy of the superblock that the device has room for and
    /// that is missing, damaged, misplaced, behind the chosen one, of another filesystem, or at
    /// its generation without being a copy of it is also a refusal, and so is a source shorter
    /// than the device the filesystem records, [`ReadError::ShortSource`].
    /// Under [`ReadPolicy::Lenient`] every one of those is recorded in
    /// [`mirrors`](Self::mirrors) and among the [deviations passed](Self::passed_deviations),
    /// and the filesystem opens. A lenient open also reads through
    /// the next newest copy where the newest names a chunk tree or a root tree that cannot be
    /// read, and records the newer one as [`Mirror::Unreadable`].
    ///
    /// Where the newest copy lies in one of the [`BadRanges`](crate::BadRanges) of `options`, the
    /// filesystem is opened through another copy of the same record that lies in none, under
    /// either policy. What is wrong with a copy that lies in one is no fault of the
    /// filesystem's, since its bytes are not the medium's own: neither policy asks about it, and
    /// [`mirrors`](Self::mirrors) has what is there.
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        Self::open_at(src, options, RootChoice::AsMounted)
    }

    /// [`open_with`](Self::open_with), through the root tree `root` chooses.
    ///
    /// An earlier root is looked for in the ring of the newest superblock copy that verifies,
    /// and the open is through that copy alone. The root tree and the chunk tree are read as
    /// the backup record names them, and every other tree, the checksum tree among them, as
    /// that root tree names it. Where the record's chunk tree does not read, the address space
    /// is the one the superblock's chunk tree maps, and the open keeps that among the
    /// deviations it read past. The log tree is of the superblock's own transaction, and
    /// nothing is said of it under an earlier root.
    ///
    /// A block of an earlier state that a later transaction wrote again is refused as
    /// [`ReadError::WrongGeneration`] where a read reaches it.
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with). [`ReadError::NoSuchGeneration`] where
    /// [`RootChoice::Generation`] names a generation other than the superblock's own that no
    /// record of the ring is of, and under [`ReadPolicy::Strict`], [`ReadError::EarlierRoot`]
    /// where it names one the ring holds.
    pub fn open_at(src: R, options: &OpenOptions, root: RootChoice) -> Result<Self, ReadError> {
        let base = options.base;
        let mut src = Bounded::new(src, base, options.len);
        let mut found = [Mirror::Absent; MIRRORS.len()];
        // Each copy that verifies, with the algorithm it verified in.
        let mut candidates: [Option<(SuperBlock, ChecksumType)>; MIRRORS.len()] =
            [None, None, None];
        // Each candidate's bytes, so the copies that were not chosen can be held against the
        // one that was.
        let mut records: [Option<Vec<u8>>; MIRRORS.len()] = [None, None, None];

        for (index, &at) in MIRRORS.iter().enumerate() {
            // Through the shared addressing rather than by hand: `base` is a caller's and
            // `at` is the format's, and a sum that wrapped would read a superblock out of a
            // small offset the wrap landed on rather than failing.
            let Some(offset) = offset_of(base, at, 1) else {
                found[index] = Mirror::Truncated;
                continue;
            };
            let bytes = match read_exact_at(&mut src, offset, SUPER_INFO_SIZE) {
                Ok(bytes) => bytes,
                // A source that does not reach this far says nothing yet: whether the copy
                // *should* be there is a question about the device's length, and the device's
                // length is a field of a superblock not yet chosen.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    found[index] = Mirror::Truncated;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let Ok(superblock) = SuperBlock::read_from(&bytes) else {
                found[index] = Mirror::Absent;
                continue;
            };
            let Some(checksum) = superblock.checksum_type() else {
                found[index] = Mirror::Unverifiable {
                    csum_type: superblock.csum_type,
                };
                continue;
            };
            if !checksum.holds(&bytes) {
                found[index] = Mirror::Damaged;
                continue;
            }
            if superblock.bytenr != at {
                found[index] = Mirror::Misplaced {
                    bytenr: superblock.bytenr,
                };
                continue;
            }
            found[index] = Mirror::Present {
                generation: superblock.generation,
            };
            candidates[index] = Some((superblock, checksum));
            records[index] = Some(bytes);
        }

        // A primary copy that verifies names the filesystem: a copy competes with it only where
        // it is of the same filesystem and inside the device the primary describes. A
        // filesystem written over the start of a device that held another leaves that one's
        // copies past its own end and wherever it wrote none, at generations of their own —
        // observed, the pinned `mkfs.btrfs` leaves a copy at 256 GiB in place when it formats
        // a smaller filesystem on a larger device — and the newest of those is no copy of
        // this one. Where the primary does not verify, the copies are all there is.
        if let Some((primary, _)) = &candidates[0] {
            let (fsid, device) = (primary.fsid, primary.dev_item.total_bytes);
            for (index, &at) in MIRRORS.iter().enumerate().skip(1) {
                let state = match &candidates[index] {
                    Some(_) if !holds_mirror(device, at) => Mirror::OutsideDevice,
                    Some((copy, _)) if copy.fsid != fsid => Mirror::Foreign,
                    _ => continue,
                };
                found[index] = state;
                candidates[index] = None;
                records[index] = None;
            }
        }

        // The filesystem's own rule for which copy is live: the newest. Ties go to the
        // earliest location, which is the one every tool reads first.
        let mut order: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(index, copy)| copy.as_ref().map(|_| index))
            .collect();
        order.sort_by_key(|&index| {
            let generation = candidates[index]
                .as_ref()
                .map_or(0, |(sb, _)| sb.generation);
            (std::cmp::Reverse(generation), index)
        });
        if order.is_empty() {
            // Nothing usable. Which of these went wrong is worth telling apart: a source with
            // no btrfs in it is a different answer from a btrfs whose superblock has been
            // damaged, or from one checksummed in a way nothing here computes, and a caller
            // pointed at the wrong file wants the first. The first copy there is anything to
            // say of is the one the answer is about, at the place it was read from.
            return Err(found
                .iter()
                .zip(MIRRORS)
                .find_map(|(state, at)| match *state {
                    Mirror::Damaged => Some(ReadError::BadChecksum {
                        object: "superblock",
                        at,
                    }),
                    Mirror::Unverifiable { csum_type } => {
                        Some(ReadError::UnsupportedChecksum { csum_type })
                    }
                    Mirror::Misplaced { bytenr } => Some(ReadError::MisplacedSuperblock {
                        expected: at,
                        bytenr,
                    }),
                    _ => None,
                })
                .unwrap_or(ReadError::NotBtrfs));
        }

        // A copy in the listed ranges gives way to one outside them that is the same record.
        let listed = Listed::of(options);
        let in_list = |index: usize| listed.within(MIRRORS[index], SUPER_INFO_SIZE as u64);
        let first = order[0];
        let elsewhere = in_list(first).next().and_then(|_| {
            order.iter().position(|&index| {
                let (Some(a), Some(b)) = (&records[index], &records[first]) else {
                    return false;
                };
                in_list(index).next().is_none() && same_record(a, b)
            })
        });
        if let Some(nth) = elsewhere {
            let other = order.remove(nth);
            order.insert(0, other);
        }

        // The newest copy is the filesystem wherever its trees read. Where they do not, a
        // lenient read takes the next newest: a copy that names a chunk tree or a root tree
        // that cannot be read describes no filesystem a read can reach, and an older copy
        // whose trees are all there describes one. The first refusal is the answer where no
        // copy opens, unless the source fails, and a strict read asks the newest alone.
        let mut passed_over: Vec<(usize, u64)> = Vec::new();
        let mut first_refusal: Option<ReadError> = None;
        let last = order.len() - 1;
        for (nth, &chosen) in order.iter().enumerate() {
            let generation = candidates[chosen]
                .as_ref()
                .map_or(0, |(sb, _)| sb.generation);
            match Self::through(src, (options, root), chosen, found, &candidates, &records) {
                Ok(mut volume) => {
                    for &(index, generation) in &passed_over {
                        volume.mirrors[index] = Mirror::Unreadable { generation };
                    }
                    // A lenient open has gone on past each copy a strict one refuses.
                    let live = volume.superblock.generation;
                    for (index, state) in volume.mirrors.into_iter().enumerate() {
                        if of_listed_bytes(&listed, index, state) {
                            // A copy before the live one is one the open would have taken.
                            for range in in_list(index).filter(|_| index < chosen) {
                                volume.passed.spare(&range);
                            }
                        } else if let Some(anomaly) = mirror_anomaly(index, state, live) {
                            volume.passed.note(anomaly.to_finding(0));
                        }
                    }
                    if nth == 0 && elsewhere.is_some() {
                        for range in in_list(first) {
                            volume.passed.spare(&range);
                        }
                    }
                    return Ok(volume);
                }
                Err((refusal, returned)) => {
                    src = returned;
                    // A chosen generation is looked for in the newest copy's ring alone.
                    let retry = options.policy == ReadPolicy::Lenient
                        && nth < last
                        && root == RootChoice::AsMounted
                        && names_unreadable_trees(&refusal);
                    // The source failing is the answer whatever a newer copy was refused for:
                    // whether this copy opens was not found out.
                    if matches!(refusal, ReadError::Io { .. }) {
                        return Err(refusal);
                    }
                    first_refusal.get_or_insert(refusal);
                    if !retry {
                        break;
                    }
                    passed_over.push((chosen, generation));
                }
            }
        }
        Err(first_refusal.expect("at least one copy was tried, and it was refused"))
    }

    /// Open the filesystem through the superblock copy at `chosen`, handing the source back
    /// with the refusal where that copy does not open.
    ///
    /// Everything that depends on which copy is the live one is decided here: what each other
    /// copy is relative to it, what a strict read refuses of them, and whether the chunk tree
    /// and the top of the root tree it names can be read.
    fn through(
        mut src: Bounded<R>,
        (options, root): (&OpenOptions, RootChoice),
        chosen: usize,
        mut found: [Mirror; MIRRORS.len()],
        candidates: &[Option<(SuperBlock, ChecksumType)>; MIRRORS.len()],
        records: &[Option<Vec<u8>>; MIRRORS.len()],
    ) -> Result<Self, (ReadError, Bounded<R>)> {
        let base = options.base;
        let (superblock, checksum) = candidates[chosen]
            .clone()
            .expect("the chosen copy was parsed");
        let prepared = (|| {
            check_readable(&superblock)?;

            // A copy at the live generation is the live record but for its checksum and its
            // own location, which is how every transaction writes them, and for the log tree
            // where the live copy is the first. One that differs anywhere else is not a copy
            // of this filesystem's live state, however well its checksum covers it.
            let live = records[chosen].as_ref().expect("the chosen copy was read");
            let without_log = (chosen == 0 && superblock.log_root != 0).then(|| {
                let mut committed = live.clone();
                SuperBlock::clear_log(&mut committed);
                committed
            });
            for (index, record) in records.iter().enumerate() {
                if let (Some(record), Mirror::Present { generation }) = (record, found[index])
                    && generation == superblock.generation
                    && !same_record(record, live)
                    && !without_log
                        .as_ref()
                        .is_some_and(|committed| same_record(record, committed))
                {
                    found[index] = Mirror::Diverged { generation };
                }
            }

            // Now that the device's length is known, each location that is not a superblock
            // can be told apart: one the device has no room for was never written, and one it
            // has room for is missing.
            let device_bytes = superblock.dev_item.total_bytes;
            for (index, &at) in MIRRORS.iter().enumerate() {
                if !holds_mirror(device_bytes, at) {
                    found[index] = Mirror::OutsideDevice;
                }
            }
            if options.policy == ReadPolicy::Strict {
                let listed = Listed::of(options);
                for (index, &state) in found.iter().enumerate() {
                    if of_listed_bytes(&listed, index, state) {
                        continue;
                    }
                    let Some((_, fault)) = state.fault(superblock.generation) else {
                        continue;
                    };
                    return Err(ReadError::MirrorDisagreement {
                        mirror: index,
                        at: MIRRORS[index],
                        fault,
                    });
                }
            }

            let bootstrap = superblock
                .sys_chunk_bytes()
                .ok_or(ReadError::BadBootstrap {
                    at: 0,
                    fault: "the recorded length of the bootstrap array is longer than the array",
                })?;
            let chunks =
                ChunkMap::from_bootstrap(bootstrap, superblock.dev_item.devid, device_bytes)?;
            let source_bytes = src.seek(SeekFrom::End(0))?.saturating_sub(base);
            Ok((chunks, source_bytes))
        })();
        let (chunks, source_bytes) = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => return Err((refusal, src)),
        };

        let cache = tree_cache(superblock.nodesize);
        let mut volume = Self {
            src,
            base,
            policy: options.policy,
            limits: options.limits,
            threads: options.threads,
            superblock: Box::new(superblock),
            checksum,
            mirrors: found,
            chunks,
            cache,
            read_through: BTreeMap::new(),
            owned_by_another: BTreeMap::new(),
            bootstrap_conflicts: Vec::new(),
            passed: PassedDeviations::new(),
            lost_passed: 0,
            aside: Box::default(),
            listed: Listed::of(options),
            asks: true,
            refused: Vec::new(),
            source_bytes,
        };
        if let Err(refusal) = volume.hold_superblock(MIRRORS[chosen]) {
            return Err((refusal, volume.src));
        }
        if let RootChoice::Generation(generation) = root
            && let Err(refusal) = volume.take_root_of(generation)
        {
            return Err((refusal, volume.src));
        }
        // A device longer than its source: the bytes past the source's end are bytes the
        // filesystem counts on and does not have, whether or not a read reaches them.
        let device = volume.superblock.dev_item.total_bytes;
        if device > source_bytes
            && let Err(refusal) = volume.pass(ReadError::ShortSource {
                device,
                held: source_bytes,
            })
        {
            return Err((refusal, volume.src));
        }
        // The chunk tree whole, since nothing else can be found without it, and the top of
        // the root tree, which names every other: a copy that leads to neither leads nowhere.
        let root_tree = volume.root_tree();
        let reached = volume.load_address_space().and_then(|()| {
            volume
                .read_tree_block(root_tree.bytenr, root_tree.generation)
                .map(|_| ())
        });
        match reached {
            Ok(()) => Ok(volume),
            Err(refusal) => Err((refusal, volume.src)),
        }
    }

    /// The superblock the filesystem was opened through: the newest copy of it that verified.
    #[must_use]
    pub fn superblock(&self) -> &SuperBlock {
        &self.superblock
    }

    /// The algorithm every checksum of the filesystem is in.
    #[must_use]
    pub fn checksum_type(&self) -> ChecksumType {
        self.checksum
    }

    /// The most threads the sectors of a file are digested on at once.
    pub(super) const fn threads(&self) -> Threads {
        self.threads
    }

    /// What was found at each of the three superblock locations, in the order [`MIRRORS`]
    /// gives them.
    ///
    /// A strict open has already refused anything but [`Mirror::OutsideDevice`] and a
    /// [`Mirror::Present`] at the live generation, outside the
    /// [`BadRanges`](crate::BadRanges) it was given, so this is what a lenient open is for.
    #[must_use]
    pub fn mirrors(&self) -> &[Mirror; MIRRORS.len()] {
        &self.mirrors
    }

    /// The bytes the source holds from where the filesystem begins, measured at open, and
    /// ending where the caller's region does.
    ///
    /// A device recording more bytes than this is longer than its source, which a
    /// [`scan`](super::Reader::scan) reports. Opening does not refuse it unless a copy of the
    /// superblock falls in the missing part, which [`Mirror::Truncated`] records.
    #[must_use]
    pub fn source_bytes(&self) -> u64 {
        self.source_bytes
    }

    /// Each deviation from the format that a read of this volume met and went on past: every
    /// place a strict read stops and a lenient one does not, the open included. Empty under a
    /// strict read.
    #[must_use]
    pub fn passed_deviations(&self) -> &PassedDeviations {
        &self.passed
    }

    /// The same account, for a read above this one to add to.
    pub(crate) fn passed_deviations_mut(&mut self) -> &mut PassedDeviations {
        &mut self.passed
    }

    /// A deviation the read in progress met: an error where the policy refuses it, and
    /// otherwise one the read goes on past, kept for
    /// [`passed_deviations`](Self::passed_deviations).
    pub(super) fn pass(&mut self, err: ReadError) -> Result<(), ReadError> {
        let anomaly = Anomaly::of(&err);
        if self.policy.is_fatal(anomaly.severity) {
            return Err(err);
        }
        self.passed.note(anomaly.to_finding(0));
        Ok(())
    }

    /// Whether a walk goes on past `fault`, which reading a block below a tree's root met: where
    /// the fault is the block's own and the policy reads on past it.
    pub(super) fn passes_lost(&self, fault: &ReadError) -> bool {
        (is_this_copys(fault) || matches!(fault, ReadError::BadTreeLevel { .. }))
            && !self.policy.is_fatal(Anomaly::of(fault).severity)
    }

    /// Keep the block at `logical` of `tree`, which `fault` says does not read and a walk went
    /// on past. `stood_for` is the key its parent records for it and the one for the block after
    /// it, where there is one: the records between them are the ones left out. `said` is the
    /// read's own account of it.
    pub(super) fn pass_lost(
        &mut self,
        (tree, logical): (u64, u64),
        fault: &ReadError,
        (first, after): (DiskKey, Option<DiskKey>),
        said: &dyn Fn(&str) -> String,
    ) {
        let objects = match after {
            Some(after) if after.objectid == first.objectid => {
                format!("object {}", first.objectid)
            }
            Some(after) => format!("objects {} to {}", first.objectid, after.objectid),
            None => format!("object {} and those after it", first.objectid),
        };
        let anomaly = Anomaly::of(fault);
        // A block of an earlier state that a later transaction wrote again.
        let read = self.generation();
        let since = match fault {
            ReadError::WrongGeneration { generation, .. } if *generation > read => {
                format!(", so the block was written again after transaction {read}, the one read")
            }
            _ => String::new(),
        };
        let block = format!(
            "{}{since}; the records it held, of {objects}, are left out",
            anomaly.detail
        );
        self.lost_passed = self.lost_passed.wrapping_add(1);
        if self
            .aside
            .lost
            .said_before(logical, self.limits.max_findings)
        {
            return;
        }
        self.note(&Anomaly {
            tree: Some(tree),
            logical: Some(logical),
            detail: said(&block),
            ..anomaly
        });
    }

    /// How many times a walk has gone on past a block that does not read.
    pub(super) fn lost_passed(&self) -> u64 {
        self.lost_passed
    }

    /// Whether a walk that goes on past a block says so only of a block no walk has gone on
    /// past before, and what that was set to: for a pass over a whole tree after the reads
    /// that said, of each block they met, whose records it held.
    pub(super) fn say_lost_once(&mut self, once: bool) -> bool {
        std::mem::replace(&mut self.aside.lost.once, once)
    }

    /// The bytes of the source that are not the medium's own, by the caller's list.
    pub(super) fn listed(&self) -> &Listed {
        &self.listed
    }

    /// Hold the `len` bytes at `physical`, which are a file's from byte `place` on, to the
    /// listed ranges.
    pub(super) fn hold_content(
        &mut self,
        physical: u64,
        len: u64,
        place: u64,
    ) -> Result<(), ReadError> {
        Ok(self
            .passed
            .hold_content(self.policy, &self.listed, physical, len, place)?)
    }

    /// Hold the `len` bytes of a file from `place` on, which are made from bytes that took in
    /// `met` of the listed ranges, or found by them. `what` is what was read there, in words.
    pub(super) fn hold_made(
        &mut self,
        what: &'static str,
        met: Vec<BadRange>,
        place: u64,
        len: u64,
    ) -> Result<(), ReadError> {
        Ok(self.passed.hold_made(self.policy, what, met, place, len)?)
    }

    /// Set whether the records a read rests on are held to the listed ranges, answering whether
    /// they were. They are not for a read that only checks one record against another, and
    /// hands back nothing that rests on what it read.
    ///
    /// Which copy of a block is read does not depend on it, so the cache holds the same block
    /// either way.
    pub(super) fn ask(&mut self, asks: bool) -> bool {
        std::mem::replace(&mut self.asks, asks)
    }

    /// Put the listed ranges aside, for a pass over the filesystem as it stands, and the blocks
    /// read under them, which may not be the copies such a pass reads. [`None`] where there are
    /// no ranges.
    pub(super) fn put_list_aside(&mut self) -> Option<(Listed, BlockCache<TreeBlock>)> {
        if self.listed.is_empty() {
            return None;
        }
        let cache = tree_cache(self.superblock.nodesize);
        Some((
            std::mem::replace(&mut self.listed, Listed::none()),
            std::mem::replace(&mut self.cache, cache),
        ))
    }

    /// Take back what [`put_list_aside`](Self::put_list_aside) gave.
    pub(super) fn take_list_back(&mut self, aside: Option<(Listed, BlockCache<TreeBlock>)>) {
        if let Some((listed, cache)) = aside {
            self.listed = listed;
            self.cache = cache;
        }
    }

    /// The listed ranges that the records of the read in progress are held to, for a visitor of
    /// a tree to ask while the volume is lent to the walk. None of them where nothing is asked.
    pub(super) fn asked(&self) -> Listed {
        if self.asks {
            self.listed.clone()
        } else {
            Listed::none()
        }
    }

    /// What the `len` bytes at `physical` take in of the listed ranges, as
    /// [`asked`](Self::asked) has them.
    pub(super) fn listed_in(&self, physical: u64, len: usize) -> Vec<BadRange> {
        if !self.asks || self.listed.is_empty() {
            return Vec::new();
        }
        self.listed.within(physical, len as u64).collect()
    }

    /// Hold a record the read in progress rests on, `what` in words, to having been read from
    /// none of the listed bytes, where `met` are those it was read from. Refused under a policy
    /// that refuses damage, and otherwise kept as a deviation, which `described` classifies.
    pub(super) fn hold_listed(
        &mut self,
        what: &'static str,
        met: &[BadRange],
        described: impl FnOnce(&ReadError) -> Anomaly,
    ) -> Result<(), ReadError> {
        self.passed
            .hold_listed(self.policy, what, met, described, 0)
    }

    /// [`hold_listed`](Self::hold_listed), for a record of the tree `tree` in the block at
    /// `logical`, where it is in one.
    pub(super) fn hold_tree_record(
        &mut self,
        tree: u64,
        logical: Option<u64>,
        what: &'static str,
        met: &[BadRange],
    ) -> Result<(), ReadError> {
        self.hold_listed(what, met, |err| Anomaly {
            category: Category::Item,
            tree: Some(tree),
            logical,
            detail: format!("{}: {err}", tree_name(tree)),
            ..Anomaly::of(err)
        })
    }

    /// Hold the part of `block` that says what the tree `tree` holds and where, which is its
    /// header and the array after it, to the listed ranges. An item's own data is asked about
    /// by whoever takes the item, and the space between the two says nothing.
    pub(super) fn hold_index(&mut self, tree: u64, block: &TreeBlock) -> Result<(), ReadError> {
        if !self.asks || self.listed.is_empty() {
            return Ok(());
        }
        let met = self.listed_in(block.place, block.data_begins()?);
        self.hold_block(Some(tree), block.header.bytenr, &met)
    }

    /// The listed bytes under the last tree block no copy of which could be read, and forget them:
    /// what a read that failed was kept from by them. None where it failed for anything else.
    pub(super) fn take_refused(&mut self) -> Vec<BadRange> {
        std::mem::take(&mut self.refused)
    }

    /// `fault`, which no copy of the block at `logical` could be read past, where `place` is the
    /// copy that was asked first. A block in the listed ranges is named by them as well, whatever
    /// the read asks: under a policy that refuses damage, they are the refusal.
    fn refuse_block(&mut self, logical: u64, place: u64, fault: ReadError) -> ReadError {
        let len = u64::from(self.superblock.nodesize);
        let met: Vec<BadRange> = self.listed.within(place, len).collect();
        self.refused.clone_from(&met);
        self.hold_block(None, logical, &met).err().unwrap_or(fault)
    }

    /// What the whole of `block` takes in of the listed ranges.
    pub(super) fn listed_in_block(&self, block: &TreeBlock) -> Vec<BadRange> {
        self.listed_in(block.place, block.bytes.len())
    }

    /// Hold the block at `logical`, a block of `tree` where that is known, to the listed ranges
    /// `met` that it was read from.
    pub(super) fn hold_block(
        &mut self,
        tree: Option<u64>,
        logical: u64,
        met: &[BadRange],
    ) -> Result<(), ReadError> {
        self.hold_listed(TREE_BLOCK, met, |err| {
            let named = tree.map_or_else(String::new, |tree| format!("{}: ", tree_name(tree)));
            Anomaly {
                category: Category::Tree,
                tree,
                logical: Some(logical),
                detail: format!("{named}{err}, so records of the tree may be missing"),
                ..Anomaly::of(err)
            }
        })
    }

    /// Hold the superblock copy at `at`, which the filesystem is opened through, to the listed
    /// ranges, as far as the end of the bootstrap array it holds. What follows that is not read.
    fn hold_superblock(&mut self, at: u64) -> Result<(), ReadError> {
        let array = ondisk::BACKUP_ROOTS_OFFSET - ondisk::SYS_CHUNK_ARRAY_SIZE;
        let held = array + self.superblock.sys_chunk_array_size as usize;
        let met = self.listed_in(at, held);
        self.hold_listed("the superblock", &met, |err| Anomaly {
            category: Category::Superblock,
            ..Anomaly::of(err)
        })
    }

    /// Keep `anomaly`, which a lenient read has gone on past.
    pub(super) fn note(&mut self, anomaly: &Anomaly) {
        self.passed.note(anomaly.to_finding(0));
    }

    /// The map from logical addresses to places on the device, complete once the chunk tree
    /// has been read.
    #[must_use]
    pub fn chunk_map(&self) -> &ChunkMap {
        &self.chunks
    }

    /// How strictly this volume is being read.
    #[must_use]
    pub fn policy(&self) -> ReadPolicy {
        self.policy
    }

    /// The caps this volume was opened under.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// How long one tree block is, which is the filesystem's node size.
    #[must_use]
    pub fn node_size(&self) -> u32 {
        self.superblock.nodesize
    }

    /// The root tree, whose items name every other tree: the superblock's own, or the one the
    /// [earlier root](Self::earlier_root) names where the filesystem is read through one.
    #[must_use]
    pub fn root_tree(&self) -> TreeRoot {
        match &self.aside.earlier {
            Some(backup) => TreeRoot {
                objectid: objectid::ROOT_TREE,
                bytenr: backup.tree_root,
                level: backup.tree_root_level,
                generation: backup.tree_root_gen,
            },
            None => TreeRoot {
                objectid: objectid::ROOT_TREE,
                bytenr: self.superblock.root,
                level: self.superblock.root_level,
                generation: self.superblock.generation,
            },
        }
    }

    /// The chunk tree, which the bootstrap array exists to make reachable: the superblock's
    /// own, or the one the [earlier root](Self::earlier_root) names where the address space is
    /// read through it.
    #[must_use]
    pub fn chunk_tree(&self) -> TreeRoot {
        match &self.aside.earlier {
            Some(backup) if self.aside.chunks_as_mounted.is_none() => TreeRoot {
                objectid: objectid::CHUNK_TREE,
                bytenr: backup.chunk_root,
                level: backup.chunk_root_level,
                generation: backup.chunk_root_gen,
            },
            _ => TreeRoot {
                objectid: objectid::CHUNK_TREE,
                bytenr: self.superblock.chunk_root,
                level: self.superblock.chunk_root_level,
                generation: self.superblock.chunk_root_generation,
            },
        }
    }

    /// The backup root the filesystem is read through, where [`open_at`](Self::open_at) chose
    /// an earlier one than the superblock's own; [`None`] where it is read as a mount reads it.
    #[must_use]
    pub fn earlier_root(&self) -> Option<&RootBackup> {
        self.aside.earlier.as_ref()
    }

    /// The generation of the root tree the filesystem is read through: the superblock's own, or
    /// the [earlier root](Self::earlier_root)'s.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.root_tree().generation
    }

    /// Whether the address space is the one the superblock's chunk tree maps while the
    /// filesystem is read through an [earlier root](Self::earlier_root): the chunk tree that
    /// root's record names does not read.
    #[must_use]
    pub fn chunks_as_mounted(&self) -> bool {
        self.aside.chunks_as_mounted.is_some()
    }

    /// What a scan says of the root tree the filesystem is read through, where it is an
    /// earlier one than the superblock's own.
    pub(super) fn earlier_anomalies(&self) -> Vec<Anomaly> {
        let Some(backup) = &self.aside.earlier else {
            return Vec::new();
        };
        let earlier = Anomaly::of(&ReadError::EarlierRoot {
            generation: backup.tree_root_gen,
            live: self.superblock.generation,
        });
        let chunks = self.aside.chunks_as_mounted.clone();
        std::iter::once(earlier).chain(chunks).collect()
    }

    /// Every record of the superblock's ring that names a root tree, in slot order, and whether
    /// the top block of that tree reads.
    ///
    /// A record never written is zeros and is left out. Asking reads up to one tree block for
    /// each record and keeps nothing: what a block fails is no deviation of the read in
    /// progress.
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] where the source fails other than by ending.
    pub fn backup_roots(&mut self) -> Result<Vec<BackupRoot>, ReadError> {
        let live = self.superblock.generation;
        let ring = self.superblock.backup_roots;
        let mut held = Vec::with_capacity(ring.len());
        for (slot, backup) in ring.into_iter().enumerate() {
            if backup.tree_root == 0 {
                continue;
            }
            let reads = match self.probe(backup.tree_root, backup.tree_root_gen) {
                Ok(()) => true,
                Err(fault @ ReadError::Io { .. }) => return Err(fault),
                Err(_) => false,
            };
            held.push(BackupRoot {
                slot,
                backup,
                live: backup.tree_root_gen == live,
                reads,
            });
        }
        Ok(held)
    }

    /// Whether any copy of the tree block at `logical` reads at `generation`, leaving the
    /// cache, the deviations kept and the account of the listed ranges as they are.
    fn probe(&mut self, logical: u64, generation: u64) -> Result<(), ReadError> {
        let len = u64::from(self.superblock.nodesize);
        let mut first = None;
        for place in self.chunks.copies_of(logical, len)? {
            match self.read_copy(logical, place, len, Some(generation)) {
                Ok(_) => return Ok(()),
                Err(fault @ ReadError::Io { .. }) => return Err(fault),
                Err(fault) => {
                    first.get_or_insert(fault);
                }
            }
        }
        Err(first.unwrap_or(ReadError::UnmappedLogical { logical, len }))
    }

    /// Read the filesystem through the root tree transaction `generation` left, where that is
    /// an earlier one than the superblock's own.
    fn take_root_of(&mut self, generation: u64) -> Result<(), ReadError> {
        let live = self.superblock.generation;
        if generation == live {
            return Ok(());
        }
        let earlier = |backup: &&RootBackup| backup.tree_root != 0 && backup.tree_root_gen < live;
        let ring = self.superblock.backup_roots;
        let Some(backup) = ring
            .iter()
            .filter(earlier)
            .find(|backup| backup.tree_root_gen == generation)
        else {
            let mut held: Vec<u64> = ring
                .iter()
                .filter(earlier)
                .map(|backup| backup.tree_root_gen)
                .collect();
            held.sort_unstable();
            held.dedup();
            return Err(ReadError::NoSuchGeneration {
                generation,
                live,
                held,
            });
        };
        self.pass(ReadError::EarlierRoot { generation, live })?;
        self.aside.earlier = Some(*backup);
        Ok(())
    }

    /// The whole address space: the chunk tree read through the bootstrap map. Where an
    /// [earlier root](Self::earlier_root) names a chunk tree that does not read, the superblock's
    /// own is read in its place, and the read keeps that.
    fn load_address_space(&mut self) -> Result<(), ReadError> {
        let fault = match self.load_chunk_tree() {
            Err(fault) => fault,
            Ok(()) => return Ok(()),
        };
        let Some(backup) = self.aside.earlier.as_ref().copied() else {
            return Err(fault);
        };
        // The source failing is the answer, whatever another tree would have read.
        if matches!(fault, ReadError::Io { .. }) {
            return Err(fault);
        }
        // From the bootstrap again: a chunk tree that failed part way has added what it read.
        let bootstrap = self
            .superblock
            .sys_chunk_bytes()
            .ok_or(ReadError::BadBootstrap {
                at: 0,
                fault: "the recorded length of the bootstrap array is longer than the array",
            })?;
        let (devid, device) = (
            self.superblock.dev_item.devid,
            self.superblock.dev_item.total_bytes,
        );
        self.chunks = ChunkMap::from_bootstrap(bootstrap, devid, device)?;
        self.bootstrap_conflicts.clear();
        let kept = Anomaly {
            category: Category::ChunkMap,
            severity: Severity::Integrity,
            tree: Some(objectid::CHUNK_TREE),
            logical: Some(backup.chunk_root),
            detail: format!(
                "the chunk tree transaction {} left does not read ({fault}), and the address \
                 space is read as the superblock's chunk tree maps it",
                backup.tree_root_gen
            ),
        };
        self.note(&kept);
        self.aside.chunks_as_mounted = Some(kept);
        self.load_chunk_tree()
    }

    /// Every tree the filesystem has.
    ///
    /// Two of them come from the superblock and are first: **the root tree**, which holds no
    /// record of itself, and **the chunk tree**, which cannot be in the root tree since
    /// reading the root tree needs the chunk tree already. Every other tree — the extent,
    /// device, checksum, uuid, free-space and block-group trees, the top-level filesystem
    /// tree, and one per subvolume — follows in key order.
    ///
    /// # Errors
    ///
    /// Whatever reading the root tree does, and [`ReadError::BadRootItem`] where an item that
    /// should name a tree does not describe one.
    pub fn tree_roots(&mut self) -> Result<Vec<TreeRoot>, ReadError> {
        let mut roots = vec![self.root_tree(), self.chunk_tree()];
        let mut failure = None;
        let root_tree = self.root_tree();
        let (listed, mut met) = (self.asked(), Vec::new());
        self.tree(root_tree).for_each_placed(|key, data, place| {
            if key.kind != ItemType::ROOT_ITEM {
                return true;
            }
            met.extend(listed.within(place.at, data.len() as u64));
            match RootItem::read_from(data) {
                Ok(item) => {
                    roots.push(TreeRoot {
                        objectid: key.objectid,
                        bytenr: item.bytenr,
                        level: item.level,
                        generation: item.generation,
                    });
                    true
                }
                Err(e) => {
                    failure = Some(ReadError::BadRootItem {
                        objectid: key.objectid,
                        source: e,
                    });
                    false
                }
            }
        })?;
        self.hold_tree_record(objectid::ROOT_TREE, None, A_RECORD, &met)?;
        match failure {
            Some(e) => Err(e),
            None => Ok(roots),
        }
    }

    /// A handle on one tree, for searching or iterating it.
    pub fn tree(&mut self, root: TreeRoot) -> Tree<'_, R> {
        Tree::new(self, root)
    }

    /// One tree block, fetched through the chunk map and checked before it is handed back.
    ///
    /// Four things are checked, and each catches a different way of arriving at the wrong
    /// bytes: the checksum covers what was read, the block says it lives where it was fetched
    /// from, it belongs to this filesystem, and its height is one the format defines. What
    /// `nritems` may be depends on what the block is being read *as*, so that bound is applied
    /// where the array is walked rather than here.
    ///
    /// # Errors
    ///
    /// [`ReadError::UnmappedLogical`] where the chunk map does not cover the address,
    /// [`ReadError::BadChecksum`] where the block's checksum does not cover it, and
    /// [`ReadError::BadTreeBlock`] for each of the other three.
    ///
    /// A block in a mirrored block group has a copy for each of its stripes. A strict read
    /// takes the first and refuses the block where it fails. A lenient read takes the next copy
    /// where one fails its checks or lies past the end of the source, fails only where every
    /// copy does, and the filesystem's [`scan`](super::Reader::scan) names each block it read
    /// that way. A source that fails a read any other way fails the block with
    /// [`ReadError::Io`], whatever an earlier copy was refused for.
    ///
    /// Under either policy, a copy that lies in none of the [`BadRanges`](crate::BadRanges) the
    /// volume was opened with is asked before one that does. A strict read refuses a block taken
    /// from a listed byte all the same, and a lenient one keeps it among the
    /// [deviations passed](Self::passed_deviations).
    pub fn read_block(&mut self, logical: u64) -> Result<TreeBlock, ReadError> {
        let block = self.fetch(logical, None)?;
        let met = self.listed_in_block(&block);
        self.hold_block(None, logical, &met)?;
        Ok(block)
    }

    /// The tree block at `logical`, as a tree reaches it: [`read_block`](Self::read_block)'s
    /// checks, and one more — the block was written by transaction `generation`, which is
    /// what the root item or the parent's pointer that led here records for it.
    ///
    /// A block at the right address, with a checksum that covers it, can still be the wrong
    /// block: one from an earlier transaction, left at an address the filesystem has since
    /// written again, verifies exactly as the right one does. The generation is what tells
    /// them apart, so a copy at another one is a copy that failed its checks — a strict read
    /// refuses it, and a lenient one reads through to the next copy as it would for a bad
    /// checksum.
    pub(super) fn read_tree_block(
        &mut self,
        logical: u64,
        generation: u64,
    ) -> Result<TreeBlock, ReadError> {
        self.fetch(logical, Some(generation))
    }

    /// One tree block, checked, and checked to be from `generation` where one is expected.
    ///
    /// A block already held answers only where it is from the generation asked for: two
    /// pointers to one address that expect different transactions are a filesystem that does
    /// not describe itself consistently, and the copies are read again so the one asked for is
    /// judged on its own bytes rather than on whichever pointer reached the address first.
    ///
    /// A block held after a lenient read took it from a later copy is that deviation each time
    /// it answers, so a read the cache serves it to has gone past it as the first read did.
    fn fetch(&mut self, logical: u64, generation: Option<u64>) -> Result<TreeBlock, ReadError> {
        if let Some(block) = self.cache.get(logical)
            && generation.is_none_or(|expected| block.header.generation == expected)
        {
            let block = block.clone();
            if let Some(through) = self.read_through.get(&logical) {
                self.passed.note(through.anomaly(logical).to_finding(0));
            }
            return Ok(block);
        }
        let len = u64::from(self.superblock.nodesize);
        self.refused.clear();
        let mut first: Option<(usize, ReadError)> = None;
        let places = self.chunks.copies_of(logical, len)?;
        let mut order: Vec<usize> = (0..places.len()).collect();
        if !self.listed.is_empty() {
            // The copies outside the listed ranges, and then the others.
            order.sort_by_key(|&copy| self.listed.within(places[copy], len).next().is_some());
        }
        let asked_first = order[0];
        for copy in order {
            match self.read_copy(logical, places[copy], len, generation) {
                Ok(block) => {
                    if asked_first != 0 && copy != 0 {
                        for range in self.listed.within(places[0], len) {
                            self.passed.spare(&range);
                        }
                    }
                    if let Some((failed, fault)) = first {
                        let through = ReadThrough {
                            copy,
                            failed,
                            fault: fault.to_string(),
                        };
                        self.passed.note(through.anomaly(logical).to_finding(0));
                        self.read_through.insert(logical, through);
                    }
                    self.cache.insert(logical, block.clone());
                    return Ok(block);
                }
                // What a mirrored block group is for. Under a lenient read, a copy that fails
                // its own checks is read past to the next, and the scan names the block. A copy
                // the source ends before is one of those: the bytes that would have been
                // checked are not there, and the other copy may be whole.
                Err(fault) if self.policy == ReadPolicy::Lenient && is_this_copys(&fault) => {
                    first.get_or_insert((copy, fault));
                }
                // The source failing is the answer whatever an earlier copy was refused for: that
                // refusal says the block cannot be read from any copy, and this one was not read.
                Err(fault @ ReadError::Io { .. }) => return Err(fault),
                Err(fault) => {
                    let fault = first.map_or(fault, |(_, fault)| fault);
                    return Err(self.refuse_block(logical, places[asked_first], fault));
                }
            }
        }
        let (_, fault) = first.expect("a chunk has at least one copy, and each failed");
        Err(self.refuse_block(logical, places[asked_first], fault))
    }

    /// One copy of the tree block at `logical`, read from `physical` and checked — against
    /// `generation` too, where one is expected.
    fn read_copy(
        &mut self,
        logical: u64,
        physical: u64,
        len: u64,
        generation: Option<u64>,
    ) -> Result<TreeBlock, ReadError> {
        let offset =
            offset_of(self.base, physical, 1).ok_or(ReadError::UnmappedLogical { logical, len })?;
        let bytes = read_exact_at(&mut self.src, offset, len as usize)
            .map_err(|e| source_fault(e, logical, len))?;

        if !self.checksum.holds(&bytes) {
            return Err(ReadError::BadChecksum {
                object: "tree block",
                at: logical,
            });
        }
        let header = Header::read_from(&bytes)?;
        if header.bytenr != logical {
            return Err(ReadError::BadTreeBlock {
                logical,
                fault: "the block records another logical address as its own",
            });
        }
        if header.fsid != self.superblock.metadata_id() {
            return Err(ReadError::BadTreeBlock {
                logical,
                fault: "the block belongs to another filesystem",
            });
        }
        if header.level > MAX_LEVEL {
            return Err(ReadError::BadTreeBlock {
                logical,
                fault: "the block is at a height the format does not define",
            });
        }
        if let Some(expected) = generation
            && header.generation != expected
        {
            return Err(ReadError::WrongGeneration {
                logical,
                generation: header.generation,
                expected,
            });
        }
        Ok(TreeBlock {
            header,
            bytes: bytes.into(),
            place: physical,
            ordered: Ordered::default(),
        })
    }

    /// Every tree block this volume has read through a later copy because an earlier one
    /// failed its checks, by logical address. Only a lenient read does that; a strict one
    /// refuses the block instead.
    pub(super) fn read_through(&self) -> &BTreeMap<u64, ReadThrough> {
        &self.read_through
    }

    /// Record that the block at `logical`, reached through a tree that shares no block with
    /// another, records `owner` as the tree it belongs to.
    pub(super) fn found_owned_by(&mut self, logical: u64, owner: u64) {
        self.passed
            .note(owner_anomaly(logical, owner).to_finding(0));
        self.owned_by_another.insert(logical, owner);
    }

    /// Every block this volume has read that records another tree than the one it was reached
    /// through as its owner, by logical address, and the owner it records. Only a lenient read
    /// reads one; a strict one refuses it.
    pub(super) fn owned_by_another(&self) -> &BTreeMap<u64, u64> {
        &self.owned_by_another
    }

    /// The logical start of every chunk the chunk tree maps differently from the superblock's
    /// bootstrap array, which a lenient read keeps the bootstrap's mapping of: that mapping is
    /// the one that read the chunk tree, so it is the one known to reach it. A strict read
    /// refuses the filesystem instead. At most as many as the bootstrap array has room for.
    pub(super) fn bootstrap_conflicts(&self) -> &[u64] {
        &self.bootstrap_conflicts
    }

    /// Fill `buf` from a logical address, through the chunk map.
    ///
    /// This is the raw form of what [`read_block`](Self::read_block) does, and it exists
    /// because **a file's bytes carry nothing that identifies them**: no header saying where
    /// they live, no checksum inside the run. A data extent is verified by holding it against
    /// the checksum tree, which is a separate structure and a separate read, so this hands
    /// back the bytes at an address and says nothing about whether they are the right ones.
    ///
    /// The whole run must be inside one chunk, which is what the map guarantees for any extent
    /// a filesystem allocated: an extent never straddles a chunk boundary. Where the chunk is
    /// mirrored, the first copy is the one read, whether or not it lies in the
    /// [`BadRanges`](crate::BadRanges) the volume was opened with.
    ///
    /// # Errors
    ///
    /// [`ReadError::UnmappedLogical`] where the chunk map does not cover the whole run,
    /// [`ReadError::SourceEnds`] where the source ends before the run does, and
    /// [`ReadError::Io`] where the source fails.
    pub fn read_at(&mut self, logical: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let physical = self.chunks.translate(logical, buf.len() as u64)?;
        self.read_placed(logical, physical, buf)
    }

    /// Fill `buf` from `physical`, which is where the chunk map places one copy of the
    /// `buf.len()` bytes at `logical`: [`read_at`](Self::read_at) from a copy a caller has
    /// translated the run to.
    pub(super) fn read_placed(
        &mut self,
        logical: u64,
        physical: u64,
        buf: &mut [u8],
    ) -> Result<(), ReadError> {
        let len = buf.len() as u64;
        let offset =
            offset_of(self.base, physical, 1).ok_or(ReadError::UnmappedLogical { logical, len })?;
        // Straight into the caller's buffer: this is the per-sector step of a data verify,
        // where an allocating read would cost a fresh buffer per sector of the volume.
        read_exact_into(&mut self.src, offset, buf).map_err(|e| source_fault(e, logical, len))
    }

    /// Read the chunk tree through the bootstrap map, adding every chunk it names.
    ///
    /// This is the second half of the bootstrap: after it, the map covers the whole address
    /// space rather than only the part that holds the chunk tree.
    fn load_chunk_tree(&mut self) -> Result<(), ReadError> {
        let devid = self.superblock.dev_item.devid;
        let device_bytes = self.superblock.dev_item.total_bytes;
        // Gathered before insertion rather than inserted during the walk, because the walk
        // borrows the volume the map lives in — and because a chunk tree that turns out to
        // overlap itself should leave the bootstrap map intact rather than half-extended.
        let mut found = Vec::new();
        let mut failure = None;
        let chunk_tree = self.chunk_tree();
        let (listed, mut met) = (self.asked(), Vec::new());
        self.tree(chunk_tree).for_each_placed(|key, data, place| {
            if key.kind != ItemType::CHUNK_ITEM {
                return true;
            }
            met.extend(listed.within(place.at, data.len() as u64));
            match Chunk::read_from(data) {
                Ok(chunk) if data.len() >= chunk.encoded_len() => {
                    found.push((*key, chunk, data[..chunk.encoded_len()].to_vec()));
                    true
                }
                Ok(chunk) => {
                    failure = Some(ReadError::BadChunk {
                        logical: key.offset,
                        fault: "a chunk item declares more stripes than the item holds",
                    });
                    let _ = chunk;
                    false
                }
                Err(e) => {
                    failure = Some(e.into());
                    false
                }
            }
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        self.hold_tree_record(objectid::CHUNK_TREE, None, A_RECORD, &met)?;
        for (key, chunk, record) in found {
            // The bootstrap array carries a copy of the system chunks the chunk tree also
            // records, so meeting one again is the ordinary case rather than a conflict. The
            // repeated record is validated as every other record is, and then held against the
            // copy already mapped: the same mapping is skipped, and a different one is two
            // places for one address. A strict read refuses that; a lenient one keeps the
            // bootstrap's mapping, which is the one that has just read the chunk tree, and
            // the scan names the chunk. A record overlapping a mapping without starting where
            // it does is the overlap `insert` refuses.
            if let Some(existing) = self.chunks.chunk_at(key.offset)
                && existing.logical == key.offset
            {
                let repeated = ChunkMap::mapped(&key, &chunk, &record, devid, device_bytes)?;
                if repeated == *existing {
                    continue;
                }
                self.pass(ReadError::BootstrapConflict {
                    logical: key.offset,
                })?;
                self.bootstrap_conflicts.push(key.offset);
                continue;
            }
            self.chunks
                .insert(&key, &chunk, &record, devid, device_bytes)?;
        }
        Ok(())
    }
}

/// What a finding calls an item of a tree that no file or directory of its own is known for.
pub(super) const A_RECORD: &str = "a record of the tree";

/// What a finding calls a block of a tree.
pub(super) const TREE_BLOCK: &str = "a block of the tree";

/// How many bytes of tree blocks a volume holds once read: 1 MiB, which at the default 16 KiB
/// node is 64 blocks.
///
/// A tree is read from its root down, and every search of it passes through the same few
/// blocks at the top. Held, those are read and verified once, where a walk that looks each
/// entry up again would otherwise read and checksum the root of every tree it consults once
/// per lookup. A walk's searches move through the keys in order, so what it returns to is the
/// upper levels and the leaves it is working through, a few blocks per tree. Measured over a
/// tree of 24,000 files, a cache four or sixteen times this size reads no fewer blocks and
/// spends longer searching itself.
const TREE_CACHE_BYTES: usize = 1 << 20;

/// The cache a volume with `node_size` tree blocks holds: [`TREE_CACHE_BYTES`] of them, and
/// never fewer than sixty-four, so the largest node the format defines holds as many blocks
/// as the default does.
fn tree_cache(node_size: u32) -> BlockCache<TreeBlock> {
    BlockCache::within(TREE_CACHE_BYTES, node_size as usize, 64)
}

/// One tree block, checked and held whole.
///
/// A block is read entire because that is what its checksum covers: verifying it means having
/// every byte, so there is nothing to be gained by fetching an item at a time.
///
/// Cloning one is cheap: the bytes are shared, so a block held by the volume's cache and
/// handed to a caller is one copy of them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeBlock {
    header: Header,
    bytes: Arc<[u8]>,
    /// Where on the device the copy it was read from begins.
    place: u64,
    /// Whether a descent has held the block's own bytes to its packing and its key order.
    ordered: Ordered,
}

/// Whether the bytes of one block have been held to the rules that rest on them alone: its
/// items are packed, and each key is above the one before it.
///
/// Both pass over every entry of the block, and the upper blocks of a tree are on the way to
/// each of its records, so they are asked once of each read of a block. Every clone of the
/// block shares the answer with the bytes it is about, and a block read again has none. Only
/// that both hold is kept: a block one of them refuses is held to them again each time, and
/// refused in the same words.
///
/// Two blocks are equal whether or not either has been asked.
#[derive(Clone, Default, Debug)]
struct Ordered(Arc<OnceLock<()>>);

impl PartialEq for Ordered {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Ordered {}

/// Where the data of an item was read from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Place {
    /// The logical address of the block that holds it.
    pub(super) block: u64,
    /// Where on the device its first byte is.
    pub(super) at: u64,
}

impl TreeBlock {
    /// What the block says about itself.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The block's bytes, the header included.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many items or child pointers the block claims, held to what it has room for.
    ///
    /// This is the one bound that cannot be applied when a block is fetched, because what a
    /// count *may* be depends on which of the two things the block holds — 25 bytes per item,
    /// 33 per child pointer — and that follows from the level.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadTreeBlock`] where the count is larger than the block could hold.
    pub fn count(&self) -> Result<usize, ReadError> {
        let each = if self.header.is_leaf() {
            ondisk::Item::SIZE
        } else {
            ondisk::KeyPtr::SIZE
        };
        let claimed = self.header.nritems as usize;
        let room = (self.bytes.len() - Header::SIZE) / each;
        if claimed > room {
            return Err(ReadError::BadTreeBlock {
                logical: self.header.bytenr,
                fault: "the block claims more entries than it has room for",
            });
        }
        Ok(claimed)
    }

    /// How far into the block its header and the array after it go.
    fn data_begins(&self) -> Result<usize, ReadError> {
        let each = if self.header.is_leaf() {
            ondisk::Item::SIZE
        } else {
            ondisk::KeyPtr::SIZE
        };
        Ok(Header::SIZE + self.count()? * each)
    }

    /// Where the data of the item at `index` was read from.
    pub(super) fn item_place(&self, index: usize) -> Result<Place, ReadError> {
        let within = Header::SIZE as u64 + u64::from(self.item(index)?.offset);
        Ok(Place {
            block: self.header.bytenr,
            // Past the device where the image says so, and there no byte is listed.
            at: self.place.saturating_add(within),
        })
    }

    /// The child pointer at `index` of an internal node.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadTreeBlock`] where the block is a leaf or `index` is past its count.
    pub fn key_ptr(&self, index: usize) -> Result<ondisk::KeyPtr, ReadError> {
        if self.header.is_leaf() {
            return Err(ReadError::BadTreeBlock {
                logical: self.header.bytenr,
                fault: "a leaf holds items rather than child pointers",
            });
        }
        if index >= self.count()? {
            return Err(ReadError::BadTreeBlock {
                logical: self.header.bytenr,
                fault: "a child pointer past the block's own count",
            });
        }
        let at = Header::SIZE + index * ondisk::KeyPtr::SIZE;
        Ok(ondisk::KeyPtr::read_from(&self.bytes[at..])?)
    }

    /// The item at `index` of a leaf.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadTreeBlock`] where the block is a node or `index` is past its count.
    pub fn item(&self, index: usize) -> Result<ondisk::Item, ReadError> {
        if !self.header.is_leaf() {
            return Err(ReadError::BadTreeBlock {
                logical: self.header.bytenr,
                fault: "an internal node holds child pointers rather than items",
            });
        }
        if index >= self.count()? {
            return Err(ReadError::BadTreeBlock {
                logical: self.header.bytenr,
                fault: "an item past the block's own count",
            });
        }
        let at = Header::SIZE + index * ondisk::Item::SIZE;
        Ok(ondisk::Item::read_from(&self.bytes[at..])?)
    }

    /// Whether the leaf's items are packed the way the format packs them.
    ///
    /// A leaf's free space is one run in the middle: the item array grows forward from the
    /// header and the data grows backward from the end of the block, with no gap between one
    /// item's data and the next's. So the first item's data ends exactly at the end of the
    /// block and every later item's ends exactly where the one before it begins.
    ///
    /// **Bounding each item separately does not imply this**, and the difference is a defect
    /// class rather than a nicety: data moved within a leaf, with the offsets moved to match,
    /// leaves every item inside the block and every item pointing at bytes that are not its
    /// own. Nothing about a bound notices, and what a reader then hands back is one record's
    /// bytes under another record's key.
    ///
    /// A block that is not a leaf is packed vacuously, and answers so.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadItem`] naming the first item whose data does not abut its neighbour's,
    /// and whatever [`item`](Self::item) refuses.
    pub fn check_leaf_packing(&self) -> Result<(), ReadError> {
        if !self.header.is_leaf() {
            return Ok(());
        }
        let count = self.count()?;
        // Item offsets are measured from the end of the header, so the region they address is
        // the block less its header.
        let mut abuts = (self.bytes.len() - Header::SIZE) as u64;
        for index in 0..count {
            let item = self.item(index)?;
            let start = u64::from(item.offset);
            if start + u64::from(item.size) != abuts {
                return Err(ReadError::BadItem {
                    logical: self.header.bytenr,
                    index,
                    fault: "the item's data does not end where the item before it begins",
                });
            }
            abuts = start;
        }
        Ok(())
    }

    /// The key of entry `index`, whichever of the two things the block holds: an item's key in
    /// a leaf, a child pointer's in a node.
    ///
    /// # Errors
    ///
    /// Whatever [`item`](Self::item) or [`key_ptr`](Self::key_ptr) refuses.
    pub fn key_at(&self, index: usize) -> Result<DiskKey, ReadError> {
        if self.header.is_leaf() {
            Ok(self.item(index)?.key)
        } else {
            Ok(self.key_ptr(index)?.key)
        }
    }

    /// Hold the block's keys against each other and against the keys its parent records.
    ///
    /// Every key must be above the one before it, in a node as in a leaf: a search over a
    /// block that is not sorted lands in the wrong place and misses what is there, rather
    /// than failing. And a block below a parent sits where the parent's keys say it does —
    /// its first key is `first`, the key the parent records for it, and its last is below
    /// `below`, the key the parent records for the block after it, or the bound the parent
    /// itself sits under. A node's keys are what a search steers by, and a checksum covers a
    /// misrouting key as faithfully as a correct one: a key that does not match the block it
    /// leads to sends a lookup past files the filesystem holds, while a walk of every block
    /// in order meets each of them and sees nothing wrong.
    ///
    /// The root of a tree has no parent, and is held to no bound.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadTreeBlock`] naming which of the three does not hold, and whatever
    /// [`key_at`](Self::key_at) refuses.
    pub fn check_keys(
        &self,
        first: Option<DiskKey>,
        below: Option<DiskKey>,
    ) -> Result<(), ReadError> {
        self.check_key_order()?;
        self.check_key_bounds(first, below)
    }

    /// [`check_leaf_packing`](Self::check_leaf_packing) and [`check_keys`](Self::check_keys),
    /// which is what a descent holds every block it reaches to, whichever block led there.
    ///
    /// What rests on the block's bytes alone is asked once of each read of the block. The keys
    /// the parent records are compared each time, since a second parent can record others.
    pub(super) fn check_placed(
        &self,
        first: Option<DiskKey>,
        below: Option<DiskKey>,
    ) -> Result<(), ReadError> {
        if self.ordered.0.get().is_none() {
            self.check_leaf_packing()?;
            self.check_key_order()?;
            let _ = self.ordered.0.set(());
        }
        self.check_key_bounds(first, below)
    }

    /// Hold each of the block's keys to being above the one before it.
    fn check_key_order(&self) -> Result<(), ReadError> {
        let mut previous: Option<DiskKey> = None;
        for index in 0..self.count()? {
            let key = self.key_at(index)?;
            if previous.is_some_and(|last| key <= last) {
                return Err(ReadError::BadTreeBlock {
                    logical: self.header.bytenr,
                    fault: "a key is not above the one before it",
                });
            }
            previous = Some(key);
        }
        Ok(())
    }

    /// Hold the first and last of the block's keys, which are in order, to the keys its parent
    /// records for it and for the block after it.
    fn check_key_bounds(
        &self,
        first: Option<DiskKey>,
        below: Option<DiskKey>,
    ) -> Result<(), ReadError> {
        let logical = self.header.bytenr;
        let count = self.count()?;
        if let Some(first) = first
            && (count == 0 || self.key_at(0)? != first)
        {
            return Err(ReadError::BadTreeBlock {
                logical,
                fault: "the block's first key is not the key its parent records for it",
            });
        }
        if let Some(below) = below
            && let Some(last) = count.checked_sub(1)
            && self.key_at(last)? >= below
        {
            return Err(ReadError::BadTreeBlock {
                logical,
                fault: "the block holds a key at or above the key its parent records for the \
                        block after it",
            });
        }
        Ok(())
    }

    /// The bytes of the item at `index`, bounded by the leaf that holds them.
    ///
    /// An item's data grows backward from the end of the block while the item array grows
    /// forward from the header, so two things must hold and both are checked: the data begins
    /// past the array, and it ends within the block. An item that failed either would
    /// otherwise be read out of the array describing it or out of whatever follows the block.
    ///
    /// **The arithmetic is done in 64 bits whatever the target's pointer width is.** Both
    /// fields are 32 bits, so their sum is bounded by 2³³ and cannot wrap a `u64` — where in
    /// `usize` it wraps on a 32-bit target and cannot on a 64-bit one, which would make this
    /// function's behaviour on a crafted leaf a property of the machine reading it and leave
    /// the difference invisible wherever development happens.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadItem`] where the item's data is not inside the space a leaf leaves for
    /// it, and whatever [`item`](Self::item) refuses.
    pub fn item_data(&self, index: usize) -> Result<&[u8], ReadError> {
        let count = self.count()?;
        let item = self.item(index)?;
        let array_end = (Header::SIZE + count * ondisk::Item::SIZE) as u64;
        let start = Header::SIZE as u64 + u64::from(item.offset);
        let end = start + u64::from(item.size);
        if start < array_end {
            return Err(ReadError::BadItem {
                logical: self.header.bytenr,
                index,
                fault: "the item's data begins inside the array describing it",
            });
        }
        if end > self.bytes.len() as u64 {
            return Err(ReadError::BadItem {
                logical: self.header.bytenr,
                index,
                fault: "the item's data runs past the end of the block",
            });
        }
        // Both casts are inside the block's own length, which the check above established.
        Ok(&self.bytes[start as usize..end as usize])
    }
}

/// Whether a refusal met opening through one superblock copy says the trees that copy names
/// cannot be read, so that another copy may still name ones that can.
///
/// A filesystem beyond this reader is beyond it through every copy, and a source that fails
/// fails for them all; neither is an answer another copy changes.
fn names_unreadable_trees(refusal: &ReadError) -> bool {
    !matches!(
        refusal,
        ReadError::UnsupportedFeatures { .. }
            | ReadError::UnsupportedChecksum { .. }
            | ReadError::UnsupportedProfile { .. }
            | ReadError::MultiDevice { .. }
            | ReadError::MirrorDisagreement { .. }
            | ReadError::Io { .. }
    )
}

/// Whether two superblock records are copies of one: the same bytes outside the checksum
/// field and the location each records as its own, which are the two fields every copy a
/// transaction writes has to itself.
fn same_record(a: &[u8], b: &[u8]) -> bool {
    let checksum = ondisk::CSUM_FIELD_LEN;
    let location = SuperBlock::BYTENR_OFFSET..SuperBlock::BYTENR_OFFSET + 8;
    a.len() == b.len()
        && a[checksum..location.start] == b[checksum..location.start]
        && a[location.end..] == b[location.end..]
}

/// Whether the filesystem this superblock describes is one this crate can read at all.
///
/// Each refusal names what it would take to read it rather than reporting an unexpected value,
/// because every one of these is a filesystem that is *fine* and simply beyond this reader.
fn check_readable(sb: &SuperBlock) -> Result<(), ReadError> {
    let unsupported = sb.incompat_flags.without(SUPPORTED_INCOMPAT);
    if !unsupported.is_empty() {
        let mut names = String::new();
        unsupported.describe(&mut names);
        return Err(ReadError::UnsupportedFeatures {
            bits: unsupported.bits(),
            names,
        });
    }
    if sb.num_devices != 1 {
        return Err(ReadError::MultiDevice {
            num_devices: sb.num_devices,
        });
    }
    for (field, value) in [("sector size", sb.sectorsize), ("node size", sb.nodesize)] {
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&value) || !value.is_power_of_two() {
            return Err(ReadError::BadGeometry {
                field,
                value: u64::from(value),
            });
        }
    }
    if sb.nodesize < sb.sectorsize {
        return Err(ReadError::BadGeometry {
            field: "node size, which is never smaller than the sector size",
            value: u64::from(sb.nodesize),
        });
    }
    // Against the id every tree block carries, not the one a person sees. The device record
    // lives in the chunk tree and belongs to the metadata; on a filesystem whose two ids are
    // one — which is every filesystem until somebody changes the visible one — the two readings
    // agree, and on one whose ids differ only this reading accepts it.
    if sb.dev_item.fsid != sb.metadata_id() {
        return Err(ReadError::BadSuperblock {
            fault: "the device it describes belongs to another filesystem",
        });
    }
    if sb.dev_item.total_bytes == 0 {
        return Err(ReadError::BadSuperblock {
            fault: "the device it describes has no length",
        });
    }
    if sb.root == 0 || sb.chunk_root == 0 {
        return Err(ReadError::BadSuperblock {
            fault: "a tree this filesystem cannot be read without has no root",
        });
    }
    Ok(())
}

/// What [`ReadError::NoSuchGeneration`] says of the earlier transactions a superblock keeps a
/// root of.
fn kept(held: &[u64]) -> String {
    let listed: Vec<String> = held.iter().map(u64::to_string).collect();
    match listed.as_slice() {
        [] => "; it keeps none of an earlier one".to_string(),
        [one] => format!("; it keeps that of transaction {one}"),
        [most @ .., last] => format!(
            "; it keeps those of transactions {} and {last}",
            most.join(", ")
        ),
    }
}

/// Whether `fault` is a verdict on the one copy of a tree block it was met at, so that another
/// copy of the same block may still be the block.
///
/// The three checks a copy is held to, and the source ending before the copy does. Any other
/// failure of the source is the source's, and reading a second place on it is no remedy.
fn is_this_copys(fault: &ReadError) -> bool {
    matches!(
        fault,
        ReadError::BadChecksum { .. }
            | ReadError::BadTreeBlock { .. }
            | ReadError::WrongGeneration { .. }
            | ReadError::SourceEnds { .. }
    )
}

/// What a read of the `len` bytes at `logical` that failed with `err` reports: a source that
/// ended is one shorter than the filesystem on it, which is the filesystem's own fault at that
/// address, and any other failure is the source's.
fn source_fault(err: std::io::Error, logical: u64, len: u64) -> ReadError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return ReadError::SourceEnds { logical, len };
    }
    err.into()
}

/// What reading a btrfs can fail on.
///
/// The variants divide into three kinds, and the difference is what a caller should do about
/// each. **These bytes are not ours** is [`NotBtrfs`](Self::NotBtrfs) alone. **This filesystem
/// is beyond this reader** is [`UnsupportedFeatures`](Self::UnsupportedFeatures),
/// [`UnsupportedChecksum`](Self::UnsupportedChecksum),
/// [`UnsupportedProfile`](Self::UnsupportedProfile) and [`MultiDevice`](Self::MultiDevice) —
/// each names a filesystem that is entirely well-formed and says what it would take. Every
/// other variant is **this filesystem does not describe itself consistently**, and each names
/// the structure and the address that made it so.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The source could not be read.
    #[error("i/o error ({kind:?}): {message}")]
    #[non_exhaustive]
    Io {
        /// How the failure classified itself.
        kind: std::io::ErrorKind,
        /// What it said.
        message: String,
    },
    /// No superblock location carries a btrfs signature.
    #[error("no btrfs superblock at any of the three locations the format defines")]
    NotBtrfs,
    /// An on-disk structure could not be recovered from the bytes holding it.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// A checksum did not cover the object it was read with.
    #[error("{object} at {at}: the checksum does not cover it")]
    #[non_exhaustive]
    BadChecksum {
        /// What was being read.
        object: &'static str,
        /// Where it was: a device offset for a superblock, a logical address for a block.
        at: u64,
    },
    /// The only superblock found records another location as its own.
    #[error("a superblock at {expected} records {bytenr} as its own location")]
    #[non_exhaustive]
    MisplacedSuperblock {
        /// Where it was read from.
        expected: u64,
        /// Where it says it lives.
        bytenr: u64,
    },
    /// Under a strict read, a copy of the superblock the device has room for is not a copy of
    /// the live one.
    #[error("superblock copy {mirror} at {at}: {fault}")]
    #[non_exhaustive]
    MirrorDisagreement {
        /// Which of the three locations, counting from zero.
        mirror: usize,
        /// Its byte offset within the device.
        at: u64,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// The filesystem's checksums name an algorithm the format does not define.
    #[error("checksum algorithm {csum_type} is not one the format defines")]
    #[non_exhaustive]
    UnsupportedChecksum {
        /// The on-disk value.
        csum_type: u16,
    },
    /// The filesystem carries a feature whose on-disk form this crate does not implement.
    #[error(
        "unsupported incompatible features: {names} ({bits:#x}){}",
        DecodersFor(*.bits)
    )]
    #[non_exhaustive]
    UnsupportedFeatures {
        /// The bits that are not supported.
        bits: u64,
        /// Their names, or their positions where the format has not defined them.
        names: String,
    },
    /// The filesystem spans devices, so this image is a part of it rather than the whole.
    #[error("a filesystem of {num_devices} devices cannot be read from one image")]
    #[non_exhaustive]
    MultiDevice {
        /// How many devices it spans.
        num_devices: u64,
    },
    /// A chunk is replicated in a way that needs more than the device in hand, or in a way the
    /// format does not define.
    #[error(
        "the chunk at {logical} has a profile this crate cannot read from one device ({flags:#x})"
    )]
    #[non_exhaustive]
    UnsupportedProfile {
        /// The chunk's logical start.
        logical: u64,
        /// Its type-and-profile word.
        flags: u64,
    },
    /// A geometry field holds a value the format does not define.
    #[error("{field} is {value}, which the format does not define")]
    #[non_exhaustive]
    BadGeometry {
        /// Which field.
        field: &'static str,
        /// What it held.
        value: u64,
    },
    /// The superblock does not describe a filesystem consistently.
    #[error("superblock: {fault}")]
    #[non_exhaustive]
    BadSuperblock {
        /// What is wrong with it.
        fault: &'static str,
    },
    /// The bootstrap array does not frame the chunks it holds.
    #[error("the superblock's bootstrap chunk array, at byte {at}: {fault}")]
    #[non_exhaustive]
    BadBootstrap {
        /// How far into the array the framing failed.
        at: usize,
        /// What was wrong.
        fault: &'static str,
    },
    /// A chunk item does not describe a mapping.
    #[error("the chunk at {logical}: {fault}")]
    #[non_exhaustive]
    BadChunk {
        /// The chunk's logical start.
        logical: u64,
        /// What was wrong.
        fault: &'static str,
    },
    /// Two chunks claim the same logical address, so it has two mappings.
    #[error("two chunks map the logical address {logical}")]
    #[non_exhaustive]
    ChunkOverlap {
        /// Where they meet.
        logical: u64,
    },
    /// No chunk maps a logical address, or a run leaves the chunk that maps its start.
    #[error("no chunk maps {len} bytes at the logical address {logical}")]
    #[non_exhaustive]
    UnmappedLogical {
        /// The address.
        logical: u64,
        /// How many bytes were wanted there.
        len: u64,
    },
    /// The source ends before bytes the filesystem maps to it do, so the source is shorter than
    /// the filesystem it holds. Every copy of the bytes was looked for where the read is a
    /// lenient one.
    #[error("the source ends before the {len} bytes at the logical address {logical} do")]
    #[non_exhaustive]
    SourceEnds {
        /// The address.
        logical: u64,
        /// How many bytes were wanted there.
        len: u64,
    },
    /// The chunk tree maps a chunk of the superblock's bootstrap array to another place than
    /// the array does. The array's mapping is the one that read the chunk tree.
    #[error(
        "the chunk tree maps the chunk at {logical} differently from the superblock's bootstrap \
         array, whose mapping read the chunk tree"
    )]
    #[non_exhaustive]
    BootstrapConflict {
        /// The chunk's logical start.
        logical: u64,
    },
    /// The device the filesystem records is longer than the source holds from where the
    /// filesystem begins, so bytes the filesystem counts on are not there. A strict read
    /// refuses it. A lenient one reads on, and a read of the bytes past the source's end meets
    /// [`SourceEnds`](Self::SourceEnds).
    #[error(
        "the device records {device} bytes and the source holds {held} from where the \
         filesystem begins"
    )]
    #[non_exhaustive]
    ShortSource {
        /// How many bytes the device records.
        device: u64,
        /// How many the source holds from where the filesystem begins.
        held: u64,
    },
    /// The filesystem is read through an earlier root than the superblock's own, and the read is
    /// a strict one.
    ///
    /// The superblock keeps the roots of the transactions before its own in its ring of backup
    /// roots. One of them is an earlier state of the filesystem, which a mount does not read, and
    /// blocks of it can have been written again since. A strict read refuses it; a lenient one
    /// reads it and keeps this among the deviations it read past.
    #[error(
        "the filesystem is read as transaction {generation} left it, by the backup root the \
         superblock keeps of it, and its newest state is transaction {live}'s"
    )]
    #[non_exhaustive]
    EarlierRoot {
        /// The transaction whose root tree is read.
        generation: u64,
        /// The superblock's own transaction.
        live: u64,
    },
    /// The superblock keeps no backup root of the transaction a read was asked for.
    #[error(
        "the superblock, at transaction {live}, keeps no backup root of transaction \
         {generation}{}", kept(.held)
    )]
    #[non_exhaustive]
    NoSuchGeneration {
        /// The transaction asked for.
        generation: u64,
        /// The superblock's own transaction.
        live: u64,
        /// The earlier transactions it keeps a root of, ascending.
        held: Vec<u64>,
    },
    /// A tree block was written by another transaction than the one its root item or its
    /// parent's pointer records for it.
    ///
    /// Its checksum, its address and its filesystem all verify, which is what makes this its
    /// own refusal: a block from an earlier transaction, left at an address the filesystem has
    /// since written again, is that shape exactly, and it is not the committed state.
    #[error(
        "the tree block at {logical} was written by transaction {generation}, and what points \
         at it records transaction {expected}"
    )]
    #[non_exhaustive]
    WrongGeneration {
        /// The block's logical address.
        logical: u64,
        /// The transaction its header records.
        generation: u64,
        /// The transaction the pointer to it records.
        expected: u64,
    },
    /// A tree block does not describe itself consistently.
    #[error("the tree block at {logical}: {fault}")]
    #[non_exhaustive]
    BadTreeBlock {
        /// The block's logical address.
        logical: u64,
        /// What was wrong.
        fault: &'static str,
    },
    /// An item's data is not inside the space its leaf leaves for it.
    #[error("item {index} of the leaf at {logical}: {fault}")]
    #[non_exhaustive]
    BadItem {
        /// The leaf's logical address.
        logical: u64,
        /// Which item.
        index: usize,
        /// What was wrong.
        fault: &'static str,
    },
    /// A root item does not say where its tree is.
    #[error("the root item for tree {objectid}: {source}")]
    #[non_exhaustive]
    BadRootItem {
        /// Which tree it should have named.
        objectid: u64,
        /// What went wrong recovering it.
        source: ParseError,
    },
    /// A descent reached a block it had already been to, so the tree is not a tree.
    #[error("the tree block at {logical} is reachable from itself")]
    #[non_exhaustive]
    TreeCycle {
        /// The block met twice.
        logical: u64,
    },
    /// A child is not one level below its parent, so the descent would not terminate.
    #[error("the tree block at {logical} is at level {level} below a parent at level {parent}")]
    #[non_exhaustive]
    BadTreeLevel {
        /// The child's logical address.
        logical: u64,
        /// The level it records.
        level: u8,
        /// The level of the block that pointed at it.
        parent: u8,
    },
    /// A read would have gathered more entries than the caller's limits allow.
    #[error("a walk of tree {objectid} reached the limit of {limit} entries")]
    #[non_exhaustive]
    TooManyEntries {
        /// Which tree.
        objectid: u64,
        /// The cap that stopped it.
        limit: usize,
    },
    /// The filesystem has no tree of that id, though something named one.
    #[error("the filesystem has no tree {objectid}")]
    #[non_exhaustive]
    MissingTree {
        /// The id that was named.
        objectid: u64,
    },
    /// A subvolume's tree holds no record of an inode something named.
    #[error("subvolume {tree} holds no inode {inode}")]
    #[non_exhaustive]
    MissingInode {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
    },
    /// A path traverses through, or a name was looked up inside, something that is not a
    /// directory.
    ///
    /// The path is the one the caller stated, which is the one it can act on — this format
    /// numbers its inodes per subvolume, so the inode the traversal stopped at names nothing to
    /// a caller. Empty where no path was involved: a directory read asked of a node that is not
    /// one.
    #[error("not a directory: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotADirectory {
        /// The path as given.
        path: Vec<u8>,
    },
    /// A link target was asked of something that is not a symbolic link.
    #[error("inode {inode} of subvolume {tree} is not a symbolic link")]
    #[non_exhaustive]
    NotASymlink {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
    },
    /// No such path.
    #[error("no such path: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotFound {
        /// The path that was asked for.
        path: Vec<u8>,
    },
    /// A name in a path, or one an image stores, is one no directory can hold.
    #[error("{} is not a name a directory can hold", crate::escape::printable(.name))]
    #[non_exhaustive]
    HostileName {
        /// The offending name.
        name: Vec<u8>,
    },
    /// A directory entry names a directory the tree already reaches by another name, or one
    /// of its own ancestors. A btrfs directory has one name and one parent, so the
    /// filesystem contradicts itself. A walk never descends into such a directory twice; a
    /// strict read refuses the filesystem for it, and a lenient one passes the repeat over.
    #[error(
        "a directory entry names directory inode {inode} of subvolume {tree}, which the tree \
         reaches by another name as well"
    )]
    #[non_exhaustive]
    RepeatedDirectory {
        /// The subvolume the directory is in.
        tree: u64,
        /// The directory's inode.
        inode: u64,
    },
    /// A directory lists one name twice. A lookup reaches one of the two entries and a listing
    /// shows both, so the directory disagrees with itself about what the name is. A walk
    /// yields the entry listed first; a strict read refuses the filesystem for the second, and
    /// a lenient one passes it over.
    #[error(
        "directory inode {directory} of subvolume {tree} lists the name {} twice",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    RepeatedName {
        /// The subvolume the directory is in.
        tree: u64,
        /// The directory's inode.
        directory: u64,
        /// The name listed twice.
        name: Vec<u8>,
    },
    /// A name an inode records of itself is not one a tree of the files no path reaches can
    /// give it: a name no directory can hold, one another inode records in the same directory,
    /// a second name of a directory, a directory that is another kind of file, or a place below
    /// the inode itself. Nothing else answers for such a name where the directory's own record
    /// of it does not read. A strict read refuses it. A lenient one goes on without the name.
    #[error(
        "inode {inode} of subvolume {tree} records the name {} in directory inode {directory}, \
         {fault}",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    OwnName {
        /// The subvolume the inode is in.
        tree: u64,
        /// The inode.
        inode: u64,
        /// The directory it records.
        directory: u64,
        /// The name it records there.
        name: Vec<u8>,
        /// Why the name is not used.
        fault: &'static str,
    },
    /// The two copies a directory keeps of an entry are not one entry: the one found by the hash
    /// of its name, which a lookup goes through, and the one kept under its place, which a
    /// listing and a walk read. A path and a listing then lead to different things, and nothing
    /// says which was meant. A strict read refuses it. A lenient one goes on with the copy it
    /// was reading.
    #[error(
        "the entry {} of directory inode {directory} of subvolume {tree} {fault}",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    EntryCopies {
        /// The subvolume the directory is in.
        tree: u64,
        /// The directory's inode.
        directory: u64,
        /// The entry's name.
        name: Vec<u8>,
        /// How the copies differ.
        fault: &'static str,
    },
    /// A directory entry records one file type and what it names another. A lookup answers from
    /// the entry without reaching the inode on some paths and from the inode on others, so the
    /// name is two kinds of thing. A strict read refuses it, and a lenient one takes the
    /// inode's own account.
    #[error(
        "the entry {} of directory inode {directory} of subvolume {tree} records one file type \
         and inode {inode}, which it names, another",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    EntryType {
        /// The subvolume the directory is in.
        tree: u64,
        /// The directory's inode.
        directory: u64,
        /// The name the entry is under.
        name: Vec<u8>,
        /// The inode it names, or the id of the subvolume.
        inode: u64,
    },
    /// An inode records a mode naming no file type, so what its name leads to is no kind of
    /// file.
    #[error(
        "inode {inode} of subvolume {tree} records file type {file_type:#o}, which names no \
         file type"
    )]
    #[non_exhaustive]
    BadInodeType {
        /// The subvolume.
        tree: u64,
        /// The inode.
        inode: u64,
        /// The file-type bits its mode records.
        file_type: u32,
    },
    /// A subvolume cannot be reached as the filesystem says it is: its record of where it is
    /// linked leads to no entry naming it, so no path reaches what it holds, its root item
    /// names another directory than the root of its tree, or its tree holds no root directory
    /// for one to continue in. A strict read refuses the filesystem. A lenient one enters the
    /// subvolume at any entry naming it and at the root of its tree, and reads one with no root
    /// directory as empty.
    #[error("subvolume {tree}: {fault}")]
    #[non_exhaustive]
    BadSubvolume {
        /// The subvolume's id.
        tree: u64,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// The records of where a subvolume is linked do not say the same thing: the subvolume's
    /// own, its parent's, and the count of the second in the subvolume's root item. Every file
    /// of it is reached by way of its own.
    #[error(
        "the records of the entry subvolume {tree} is linked by, its own, its parent's and its \
         root item's count of them, do not agree"
    )]
    #[non_exhaustive]
    SubvolumeLinks {
        /// The subvolume's id.
        tree: u64,
    },
    /// A directory entry names something that is neither an inode nor a subvolume.
    #[error("an entry of inode {inode} in subvolume {tree}: {fault} (item type {kind})")]
    #[non_exhaustive]
    BadDirEntry {
        /// The subvolume the directory is in.
        tree: u64,
        /// The directory's inode.
        inode: u64,
        /// What is wrong with it.
        fault: &'static str,
        /// The item type the entry's location named.
        kind: u8,
    },
    /// A symbolic link's target holds a NUL, which no path does. A strict read refuses it, and
    /// a lenient one takes the target to end there.
    #[error("the target of symbolic link inode {inode} in subvolume {tree} holds a NUL")]
    #[non_exhaustive]
    BadLinkTarget {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
    },
    /// An extended attribute record does not frame as a name and a value.
    #[error("the extended attributes of inode {inode} in subvolume {tree} do not frame")]
    #[non_exhaustive]
    BadXattr {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
    },
    /// An extent record does not describe a run of the file it belongs to.
    #[error("the extent at offset {at} of inode {inode} in subvolume {tree}: {fault}")]
    #[non_exhaustive]
    BadExtent {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The file offset the record is keyed by.
        at: u64,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// A file's extent records do not hold the bytes its inode says are stored for it.
    ///
    /// An inode counts the bytes of its file that extents hold, holes left out, so the count and
    /// the records say the same twice. Where the records hold fewer, one of them is missing, and
    /// the run it covered reads as a hole. A strict read refuses the file, and a lenient one
    /// reads what the records give.
    #[error(
        "inode {inode} of subvolume {tree} counts {recorded} bytes in extents, and its extent \
         records hold {held}"
    )]
    #[non_exhaustive]
    ExtentBytes {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The bytes the inode counts.
        recorded: u64,
        /// The bytes its extent records hold.
        held: u64,
    },
    /// A file's bytes are compressed by an algorithm this build does not decode.
    #[error(
        "inode {inode} of subvolume {tree} is compressed with {}, which this build does not \
         decode{}",
        crate::btrfs::ondisk::Compression::from_u8(*.compression)
            .name()
            .unwrap_or("an algorithm the format has not defined"),
        crate::compress::CompiledBy(
            crate::btrfs::decode::algorithm(crate::btrfs::ondisk::Compression::from_u8(
                *.compression
            ))
            .flatten()
        )
    )]
    #[non_exhaustive]
    UnsupportedCompression {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The on-disk algorithm byte.
        compression: u8,
    },
    /// A file's bytes are compressed with an algorithm this build decodes, and the stream is
    /// not a well-formed one.
    ///
    /// Apart from [`UnsupportedCompression`](Self::UnsupportedCompression), because the two
    /// say opposite things about the filesystem: that one is a filesystem that is entirely
    /// sound and beyond this build, and this one is a filesystem whose bytes do not hold what
    /// they say they hold.
    #[error(
        "the extent at offset {at} of inode {inode} in subvolume {tree} does not decode: {fault}"
    )]
    #[non_exhaustive]
    BadCompressedExtent {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The file offset the record is keyed by.
        at: u64,
        /// What was wrong with it, in the decoder's own words.
        fault: String,
    },
    /// A file's bytes carry an encoding beyond compression, which no release of the format
    /// defines a value for and nothing here can undo.
    #[error(
        "inode {inode} of subvolume {tree} is encoded ({encryption}, {other}), which this crate \
         does not decode"
    )]
    #[non_exhaustive]
    UnsupportedEncoding {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The encryption byte.
        encryption: u8,
        /// The other-encoding word.
        other: u16,
    },
    /// A whole-file read was asked for a file longer than the caller's cap.
    #[error(
        "inode {inode} of subvolume {tree} is {size} bytes, more than the {cap}-byte cap this \
         read is held to"
    )]
    #[non_exhaustive]
    FileTooLarge {
        /// Which subvolume.
        tree: u64,
        /// Which inode.
        inode: u64,
        /// The file's declared length.
        size: u64,
        /// The cap that applied.
        cap: u64,
    },
    /// A walk of the filesystem's names would have yielded more than the caller's cap.
    ///
    /// Separate from [`TooManyEntries`](Self::TooManyEntries), which is a cap on one B-tree
    /// walk. A filesystem holds one tree per subvolume and a walk of its *names* crosses all of
    /// them, so the two are different quantities and a caller acting on either wants to know
    /// which it hit.
    #[error("a walk of this filesystem reached the limit of {limit} names")]
    #[non_exhaustive]
    WalkTooLarge {
        /// The cap that stopped it.
        limit: usize,
    },
    /// A data extent's bytes do not match the checksum the filesystem recorded for them.
    ///
    /// The one fault in this crate that no structural check could have found: every tree is
    /// well-formed, every metadata block verifies, and the bytes of a file are not the bytes
    /// that were written.
    #[error("the data at {logical} does not match the checksum recorded for it")]
    #[non_exhaustive]
    DataChecksum {
        /// The logical address of the sector that failed.
        logical: u64,
    },
    /// The filesystem holds a log tree, and the read is a strict one.
    ///
    /// A log tree holds writes that were made durable ahead of the transaction that would
    /// have committed them. This reader reads the committed trees and does not replay a log,
    /// so what it hands back is the last committed transaction, short of those writes. A
    /// strict read refuses that; a lenient one reads it, and a scan reports it.
    #[error(
        "the filesystem holds a log tree at {log_root}: its last writes are in the log, and \
         what is read here is the transaction committed before them"
    )]
    #[non_exhaustive]
    LiveLogTree {
        /// The logical address the superblock records for the log tree's root.
        log_root: u64,
    },
    /// A file whose inode says its data is checksummed has a run with no checksum recorded.
    #[error("no checksum is recorded for the data at {logical}")]
    #[non_exhaustive]
    MissingDataChecksum {
        /// The logical address with no checksum.
        logical: u64,
    },
    /// A walk reached a name whose path is longer than the longest a walk builds, 4,096
    /// bytes, which is Linux's `PATH_MAX`.
    ///
    /// Nothing in the format bounds how deep a tree nests, so the tree is well-formed and this
    /// is a limit rather than damage: the shared surface reports it as
    /// [`TreeError::LimitExceeded`](crate::TreeError::LimitExceeded) with
    /// [`Bound::PathBytes`](crate::Bound::PathBytes), and a scan reads the tree whole.
    #[error("a path longer than this crate builds: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    PathTooLong {
        /// The path that was being built.
        path: Vec<u8>,
    },
    /// Resolving a path followed more symbolic links than
    /// [`MAX_SYMLINK_HOPS`](crate::MAX_SYMLINK_HOPS) allows.
    ///
    /// A cycle reaches it, and so does a chain that is merely long — which is the case that
    /// matters on an image this crate did not write, where the chain can be as long as somebody
    /// cared to make it.
    #[error("too many symbolic links resolving {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    SymlinkLoop {
        /// The path that was being resolved.
        path: Vec<u8>,
    },
    /// Bytes the read was to hand back lie in one of the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with. The list says so and not the
    /// filesystem, so the shared surface reports it as
    /// [`TreeError::BadRange`](crate::TreeError::BadRange). Only a strict read refuses them.
    #[error(transparent)]
    BadRange(#[from] crate::BadRangeRead),
}

io_error!(ReadError);

/// The tree engine reaches into a volume's source and its map, and nothing outside this module
/// does.
impl<R: Read + Seek> Volume<R> {
    /// This volume with a cache of `capacity` tree blocks, empty, for the tests that compare
    /// what the source is asked for at one size against another.
    #[cfg(test)]
    pub(crate) fn with_cache_capacity(mut self, capacity: usize) -> Self {
        self.cache = BlockCache::new(capacity);
        self
    }

    /// The key a search may not go past, and the tree it belongs to — used by the engine to
    /// name a limit it hit.
    pub(super) fn walk_limit(&self) -> usize {
        self.limits.max_walk_entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ondisk::{CSUM_FIELD_LEN, CompatFlags, CompatRoFlags, DevItem, SuperFlags};

    #[test]
    fn a_refused_compression_names_the_feature_that_decodes_it() {
        // zstd: an algorithm the format defines, refused only by a build that left it out.
        let refused = ReadError::UnsupportedCompression {
            tree: 5,
            inode: 257,
            compression: 3,
        };
        assert_eq!(
            refused.to_string(),
            "inode 257 of subvolume 5 is compressed with zstd, which this build does not \
             decode; the `zstd` feature compiles its decoder"
        );
        // A value the format leaves undefined has no feature to name.
        let undefined = ReadError::UnsupportedCompression {
            tree: 5,
            inode: 257,
            compression: 0x7f,
        };
        assert_eq!(
            undefined.to_string(),
            "inode 257 of subvolume 5 is compressed with an algorithm the format has not \
             defined, which this build does not decode"
        );
    }

    #[test]
    fn a_refused_compression_bit_names_the_feature_that_decodes_it() {
        // The refusal a build without the zstd decoder gives a filesystem whose feature word
        // says it stores zstd extents: it is refused at open, before any file is read.
        let mut names = String::new();
        IncompatFlags::COMPRESS_ZSTD.describe(&mut names);
        let refused = ReadError::UnsupportedFeatures {
            bits: IncompatFlags::COMPRESS_ZSTD.bits(),
            names,
        };
        assert_eq!(
            refused.to_string(),
            "unsupported incompatible features: compress-zstd (0x10); the `zstd` feature \
             compiles its decoder"
        );
        // A bit no feature decodes names nothing more.
        let mut names = String::new();
        IncompatFlags::RAID56.describe(&mut names);
        let raid = ReadError::UnsupportedFeatures {
            bits: IncompatFlags::RAID56.bits(),
            names: names.clone(),
        };
        assert_eq!(
            raid.to_string(),
            format!("unsupported incompatible features: {names} (0x80)")
        );
        // And each compression bit is supported exactly when its decoder is compiled.
        for (flag, algorithm) in COMPRESSION_BITS {
            assert_eq!(
                SUPPORTED_INCOMPAT.contains(flag),
                algorithm.available(),
                "{flag:?}"
            );
        }
    }

    fn a_superblock() -> SuperBlock {
        let mut sb = SuperBlock {
            csum: [0; CSUM_FIELD_LEN],
            fsid: [0x11; 16],
            bytenr: MIRRORS[0],
            flags: SuperFlags::NONE,
            magic: ondisk::MAGIC,
            generation: 8,
            root: 30_605_312,
            chunk_root: 22_036_480,
            log_root: 0,
            total_bytes: 1 << 30,
            bytes_used: 163_840,
            root_dir_objectid: 6,
            num_devices: 1,
            sectorsize: 4096,
            nodesize: 16_384,
            stripesize: 4096,
            sys_chunk_array_size: 0,
            chunk_root_generation: 8,
            compat_flags: CompatFlags::NONE,
            compat_ro_flags: CompatRoFlags::NONE,
            incompat_flags: IncompatFlags::MIXED_BACKREF,
            csum_type: ChecksumType::Crc32c.to_u16(),
            root_level: 0,
            chunk_root_level: 0,
            log_root_level: 0,
            dev_item: DevItem {
                devid: 1,
                total_bytes: 1 << 30,
                bytes_used: 0,
                io_align: 4096,
                io_width: 4096,
                sector_size: 4096,
                ty: 0,
                generation: 0,
                start_offset: 0,
                dev_group: 0,
                seek_speed: 0,
                bandwidth: 0,
                uuid: [0xec; 16],
                fsid: [0x11; 16],
            },
            label: [0; ondisk::LABEL_SIZE],
            cache_generation: 0,
            uuid_tree_generation: 0,
            metadata_uuid: [0; 16],
            nr_global_roots: 0,
            remap_root: 0,
            remap_root_generation: 0,
            remap_root_level: 0,
            sys_chunk_array: [0; ondisk::SYS_CHUNK_ARRAY_SIZE],
            backup_roots: [ondisk::RootBackup::default(); ondisk::NUM_BACKUP_ROOTS],
        };
        sb.sys_chunk_array_size = 0;
        sb
    }

    #[test]
    fn a_feature_bit_this_crate_does_not_implement_is_refused_by_name() {
        // The whole point of the incompatible word: the format is saying in advance that a
        // reader without the bit will misread what follows. Refusing it by name is what turns
        // the version drift this family expects into a message rather than a wrong read.
        let sb = SuperBlock {
            incompat_flags: IncompatFlags::MIXED_BACKREF | IncompatFlags::RAID_STRIPE_TREE,
            ..a_superblock()
        };
        let err = check_readable(&sb).expect_err("a stripe tree is not readable here");
        let ReadError::UnsupportedFeatures { bits, names } = err else {
            panic!("expected an unsupported-feature refusal, got {err:?}");
        };
        assert_eq!(bits, IncompatFlags::RAID_STRIPE_TREE.bits());
        // Named as `format -O` would take it, so a caller reading this refusal has the word
        // they would type to ask for such a filesystem.
        assert_eq!(names, "raid-stripe-tree");
        // And a bit the format grows after this release names its position rather than
        // vanishing, which is what makes the refusal readable.
        let future = SuperBlock {
            incompat_flags: IncompatFlags::from_bits(1 << 40),
            ..a_superblock()
        };
        let err = check_readable(&future).expect_err("a bit from the future");
        assert!(format!("{err}").contains("bit 40"), "{err}");
    }

    #[test]
    fn the_five_defaults_and_the_two_this_layer_reads_are_supported() {
        // The word the pinned baseline writes with no options at all, which must open.
        let sb = SuperBlock {
            incompat_flags: IncompatFlags::from_bits(0x361),
            ..a_superblock()
        };
        check_readable(&sb).expect("the baseline's default feature set");
        assert_eq!(SUPPORTED_INCOMPAT.bits() & 0x361, 0x361);
    }

    #[test]
    fn a_filesystem_that_spans_devices_is_refused_rather_than_read_as_a_part_of_itself() {
        let sb = SuperBlock {
            num_devices: 2,
            ..a_superblock()
        };
        assert!(matches!(
            check_readable(&sb),
            Err(ReadError::MultiDevice { num_devices: 2 })
        ));
    }

    #[test]
    fn a_geometry_the_format_does_not_define_is_refused_at_open() {
        for (sectorsize, nodesize) in [
            (2048, 16_384),  // below the floor
            (4096, 131_072), // above the ceiling
            (4096, 24_576),  // not a power of two
            (16_384, 4096),  // a node smaller than a sector
        ] {
            let sb = SuperBlock {
                sectorsize,
                nodesize,
                ..a_superblock()
            };
            assert!(
                matches!(check_readable(&sb), Err(ReadError::BadGeometry { .. })),
                "sector {sectorsize}, node {nodesize}"
            );
        }
        // And the range the pinned baseline accepts, at both ends.
        for size in [4096u32, 8192, 16_384, 32_768, 65_536] {
            let sb = SuperBlock {
                sectorsize: size,
                nodesize: size,
                ..a_superblock()
            };
            check_readable(&sb)
                .unwrap_or_else(|e| panic!("{size} is a size the format defines: {e}"));
        }
    }

    #[test]
    fn a_superblock_describing_another_filesystems_device_is_refused() {
        let mut sb = a_superblock();
        sb.dev_item.fsid = [0x22; 16];
        assert!(matches!(
            check_readable(&sb),
            Err(ReadError::BadSuperblock { .. })
        ));
        // And one whose trees have no roots at all, which would otherwise fail one call later
        // with an unmapped address and no account of why.
        for sb in [
            SuperBlock {
                root: 0,
                ..a_superblock()
            },
            SuperBlock {
                chunk_root: 0,
                ..a_superblock()
            },
        ] {
            assert!(matches!(
                check_readable(&sb),
                Err(ReadError::BadSuperblock { .. })
            ));
        }
    }

    // ── Opening a forged filesystem: the copies of the superblock, and the policy over them ──

    use crate::btrfs::forge::{CHUNK_LOGICAL, CHUNK_TREE_AT, DEVICE_BYTES, Forge, ROOT_TREE_AT};

    /// Two mebibytes past the second location, so a forged device holds two copies and not
    /// three. Sparse, so it costs the pages it writes rather than its length.
    const TWO_MIRRORS: u64 = (64 << 20) + (2 << 20);

    /// A byte past the third location plus a whole superblock, which is where the count
    /// becomes three — the boundary that has two readings a superblock apart.
    const THREE_MIRRORS: u64 = (256 << 30) + SUPER_INFO_SIZE as u64;

    #[test]
    fn a_device_carries_every_copy_of_the_superblock_it_has_room_for_and_no_other() {
        // The mirror-count rule read back from the reader's side. The third location is a quarter of a
        // terabyte in, and the device the gate builds is sparse — so the boundary that costs
        // the tier with host tools a file the host may refuse to create costs nothing here.
        for (bytes, expected) in [(DEVICE_BYTES, 1), (TWO_MIRRORS, 2), (THREE_MIRRORS, 3)] {
            let volume = Volume::open(Forge::of_size(bytes).source())
                .unwrap_or_else(|e| panic!("a {bytes}-byte device: {e}"));
            let present = volume
                .mirrors()
                .iter()
                .filter(|m| matches!(m, Mirror::Present { .. }))
                .count();
            assert_eq!(present, expected, "a device of {bytes} bytes");
            assert!(
                volume.mirrors()[expected..]
                    .iter()
                    .all(|m| *m == Mirror::OutsideDevice),
                "every location past the last copy is outside the device"
            );
        }
    }

    #[test]
    fn a_copy_is_written_only_where_the_device_holds_all_of_it() {
        // "Large enough" has two readings and they differ by one copy: a device of exactly
        // the third location has no room for the superblock that would start there.
        let exact = Volume::open(Forge::of_size(256 << 30).source()).expect("a formatted device");
        assert_eq!(exact.mirrors()[2], Mirror::OutsideDevice);
        let one_more =
            Volume::open(Forge::of_size(THREE_MIRRORS).source()).expect("a formatted device");
        assert!(matches!(one_more.mirrors()[2], Mirror::Present { .. }));
    }

    #[test]
    fn the_newest_copy_of_the_superblock_is_the_one_the_filesystem_is_read_through() {
        // The filesystem's own rule. A copy left behind by a torn write must not be the one a
        // reader believes, whichever location it sits at.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.amend_superblock(1, |sb| sb.generation = 99);
        // The root tree as that transaction wrote it, which is what makes the newer copy one
        // whose trees read and the older one a copy left behind.
        forge.amend(super::super::forge::ROOT_TREE_AT, |block| {
            let mut header = Header::read_from(block).expect("a header");
            header.generation = 99;
            header.write_to(block);
        });
        let volume = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a filesystem whose copies disagree still opens leniently");
        assert_eq!(volume.superblock().generation, 99);
        assert_eq!(
            volume.mirrors()[0].generation(),
            Some(super::super::forge::GENERATION)
        );
        assert_eq!(volume.mirrors()[1].generation(), Some(99));
    }

    #[test]
    fn a_newer_copy_naming_trees_that_do_not_read_is_passed_over_for_the_next_newest() {
        // The newest copy is the filesystem where its trees read. Here it records a later
        // transaction and a root no block of that transaction is at, while the first copy
        // names trees that are all there: a reader that held to the newest alone would call
        // the filesystem unreadable over a copy that leads nowhere. Observed: the pinned
        // checker reads such a filesystem through its first copy and reports nothing.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.amend_superblock(1, |sb| {
            sb.generation = 99;
            sb.root = CHUNK_LOGICAL;
        });
        // A strict read refuses the disagreement, as it does any between the copies.
        assert!(matches!(
            Volume::open(forge.source()),
            Err(ReadError::MirrorDisagreement { .. })
        ));
        let volume = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("the first copy names a filesystem that reads");
        assert_eq!(
            volume.superblock().generation,
            super::super::forge::GENERATION
        );
        assert_eq!(volume.mirrors()[1], Mirror::Unreadable { generation: 99 });
        assert!(matches!(volume.mirrors()[0], Mirror::Present { .. }));

        // Where no copy names trees that read, the answer is the newest one's refusal.
        forge.amend_superblock(0, |sb| sb.root = CHUNK_LOGICAL + (60 << 12));
        let refused = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .map(|_| ())
        .expect_err("neither copy leads to a root tree");
        assert!(
            matches!(refused, ReadError::WrongGeneration { .. }),
            "{refused:?}"
        );
    }

    #[test]
    fn a_copy_that_disagrees_with_the_live_one_is_refused_strictly_and_recorded_leniently() {
        // Each way a copy can be wrong, and each is a refusal under a strict read: what a
        // strict read returns is a filesystem whose every field it recognized, and a copy of
        // the superblock is a field of it.
        /// What a row does to a copy of the superblock, and what a lenient read must then
        /// say about it.
        type Damage = (&'static str, Box<dyn Fn(&mut Forge)>, Mirror);

        let damage: [Damage; 6] = [
            (
                "a checksum algorithm the format does not define",
                Box::new(|f: &mut Forge| {
                    f.amend_superblock(1, |sb| sb.csum_type = 9);
                }),
                Mirror::Unverifiable { csum_type: 9 },
            ),
            (
                "a checksum that no longer covers it",
                Box::new(|f: &mut Forge| {
                    f.break_superblock(1);
                }),
                Mirror::Damaged,
            ),
            (
                "a copy left behind by an earlier transaction",
                Box::new(|f: &mut Forge| {
                    f.amend_superblock(1, |sb| sb.generation = 1);
                }),
                Mirror::Present { generation: 1 },
            ),
            (
                "a copy written somewhere other than where it says it is",
                Box::new(|f: &mut Forge| {
                    f.copy_superblock(0, 1);
                }),
                Mirror::Misplaced { bytenr: MIRRORS[0] },
            ),
            (
                "a copy naming another filesystem",
                Box::new(|f: &mut Forge| {
                    f.amend_superblock(1, |sb| sb.fsid[0] ^= 1);
                }),
                Mirror::Foreign,
            ),
            (
                "a copy at the live generation recording another label",
                Box::new(|f: &mut Forge| {
                    f.amend_superblock(1, |sb| sb.label[0] ^= 1);
                }),
                Mirror::Diverged {
                    generation: super::super::forge::GENERATION,
                },
            ),
        ];
        for (what, apply, expected) in damage {
            let mut forge = Forge::of_size(TWO_MIRRORS);
            apply(&mut forge);
            let strict = Volume::open(forge.source()).err();
            assert!(
                matches!(
                    strict,
                    Some(ReadError::MirrorDisagreement { mirror: 1, .. })
                ),
                "{what}: {strict:?}"
            );
            let lenient = Volume::open_with(
                forge.source(),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap_or_else(|e| panic!("{what} opens leniently: {e}"));
            assert_eq!(lenient.mirrors()[1], expected, "{what}");
            assert_eq!(
                lenient.superblock().generation,
                super::super::forge::GENERATION
            );
        }
    }

    #[test]
    fn a_log_recorded_in_the_first_copy_alone_leaves_the_others_copies_of_it() {
        // What a driver leaves between two transactions: the first copy names the log, and
        // the rest are as the last transaction wrote them. `tests/unclean.rs` holds the same
        // to an image a kernel left; these are its neighbours, none of which one leaves.
        type Edit = fn(&mut SuperBlock);
        let logged: Edit = |sb| (sb.log_root, sb.log_root_level) = (CHUNK_LOGICAL, 1);
        let nothing: Edit = |_| {};
        let present = Mirror::Present {
            generation: super::super::forge::GENERATION,
        };
        let diverged = Mirror::Diverged {
            generation: super::super::forge::GENERATION,
        };
        let cases: [(&str, Edit, Edit, Mirror); 6] = [
            ("the first names a log", logged, nothing, present),
            ("both name the same log", logged, logged, present),
            ("the second alone names a log", nothing, logged, diverged),
            (
                "each names a log of its own",
                logged,
                |sb| sb.log_root = CHUNK_LOGICAL + 4096,
                diverged,
            ),
            (
                "the second keeps the height of a log it does not name",
                logged,
                |sb| sb.log_root_level = 1,
                diverged,
            ),
            (
                "the first names a log and the second another label",
                logged,
                |sb| sb.label[0] ^= 1,
                diverged,
            ),
        ];
        for (what, first, second, expected) in cases {
            let mut forge = Forge::of_size(TWO_MIRRORS);
            forge.amend_superblock(0, first).amend_superblock(1, second);
            let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
            let volume = Volume::open_with(forge.source(), &lenient)
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(volume.mirrors()[1], expected, "{what}");
            // The two policies agree: a strict open refuses what a lenient one records.
            let strict = Volume::open(forge.source()).err();
            assert_eq!(
                matches!(
                    strict,
                    Some(ReadError::MirrorDisagreement { mirror: 1, .. })
                ),
                expected == diverged,
                "{what}: {strict:?}"
            );
        }
    }

    #[test]
    fn what_no_copy_of_the_superblock_can_be_read_for_is_named_where_it_is() {
        // An algorithm the format does not define is not a checksum that failed: nothing was
        // computed, and a newer format's filesystem is not a damaged one. Comparing bytes
        // against no digest would report every block of it as damaged, which says nothing true
        // about it. Through the opener, under either policy.
        let unknown = |sb: &mut SuperBlock| sb.csum_type = 9;
        type Apply = fn(&mut Forge, &dyn Fn(&mut SuperBlock));
        let cases: [(&str, Apply, ReadError); 5] = [
            (
                "both copies name it",
                |f, unknown| {
                    f.amend_superblock(0, unknown).amend_superblock(1, unknown);
                },
                ReadError::UnsupportedChecksum { csum_type: 9 },
            ),
            (
                "the first names it and the second is damaged",
                |f, unknown| {
                    f.amend_superblock(0, unknown).break_superblock(1);
                },
                ReadError::UnsupportedChecksum { csum_type: 9 },
            ),
            (
                "the first is damaged",
                |f, _| {
                    f.break_superblock(0).break_superblock(1);
                },
                ReadError::BadChecksum {
                    object: "superblock",
                    at: MIRRORS[0],
                },
            ),
            (
                "the first is not there and the second is damaged",
                |f, _| {
                    f.erase_superblock(0).break_superblock(1);
                },
                ReadError::BadChecksum {
                    object: "superblock",
                    at: MIRRORS[1],
                },
            ),
            (
                "the first is not there and the second is the first's",
                |f, _| {
                    f.copy_superblock(0, 1).erase_superblock(0);
                },
                ReadError::MisplacedSuperblock {
                    expected: MIRRORS[1],
                    bytenr: MIRRORS[0],
                },
            ),
        ];
        for (what, apply, expected) in cases {
            let mut forge = Forge::of_size(TWO_MIRRORS);
            apply(&mut forge, &unknown);
            for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
                let options = OpenOptions::new().policy(policy);
                let err = Volume::open_with(forge.source(), &options).err();
                assert_eq!(
                    err.map(|e| format!("{e:?}")),
                    Some(format!("{expected:?}")),
                    "{what}, {policy:?}"
                );
            }
        }

        // And where one copy names it and another verifies, the filesystem is read through
        // the other.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.amend_superblock(0, unknown);
        let volume = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("the second copy is intact");
        assert_eq!(volume.mirrors()[0], Mirror::Unverifiable { csum_type: 9 });
        assert!(matches!(volume.mirrors()[1], Mirror::Present { .. }));
    }

    #[test]
    fn a_damaged_first_copy_is_read_through_the_second_rather_than_refused_outright() {
        // The reason there is more than one copy. Under a lenient read the filesystem opens
        // through the surviving copy and says which one was damaged.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.break_superblock(0);
        let volume = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("the second copy is intact");
        assert_eq!(volume.mirrors()[0], Mirror::Damaged);
        assert!(matches!(volume.mirrors()[1], Mirror::Present { .. }));

        // And with every copy damaged there is nothing to read through, which is a checksum
        // refusal rather than "these bytes are not a btrfs" — the two say different things
        // about a source and a caller pointed at the wrong file wants the second.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.break_superblock(0).break_superblock(1);
        assert!(matches!(
            Volume::open_with(
                forge.source(),
                &OpenOptions::new().policy(ReadPolicy::Lenient)
            )
            .err(),
            Some(ReadError::BadChecksum {
                object: "superblock",
                ..
            })
        ));
    }

    #[test]
    fn a_source_with_no_btrfs_in_it_says_so_rather_than_naming_a_structure() {
        let empty = std::io::Cursor::new(vec![0u8; 1 << 20]);
        assert!(matches!(
            Volume::open(empty).err(),
            Some(ReadError::NotBtrfs)
        ));
        // A source too short to hold even the first location is the same answer: not ours.
        let tiny = std::io::Cursor::new(vec![0u8; 1024]);
        assert!(matches!(
            Volume::open(tiny).err(),
            Some(ReadError::NotBtrfs)
        ));
    }

    #[test]
    fn a_source_shorter_than_the_device_it_describes_is_reported_as_that() {
        // The image in hand is not the whole of the filesystem it claims to be. The first
        // copy still reads, so this is a statement about the copies that do not.
        let forge = Forge::of_size(TWO_MIRRORS);
        let short = forge.truncated(2 << 20);
        assert!(matches!(
            Volume::open(short).err(),
            Some(ReadError::MirrorDisagreement { mirror: 1, .. })
        ));
        let short = forge.truncated(2 << 20);
        let lenient = Volume::open_with(short, &OpenOptions::new().policy(ReadPolicy::Lenient))
            .expect("lenient");
        assert_eq!(lenient.mirrors()[1], Mirror::Truncated);
        assert_eq!(lenient.mirrors()[1].generation(), None);
        let passed = lenient.passed_deviations().findings();
        assert_eq!(passed.len(), 2, "{passed:?}");
        assert!(
            passed
                .iter()
                .any(|f| f.detail.contains("copy 1 of the superblock"))
        );
        assert!(
            passed
                .iter()
                .any(|f| f.detail.contains("and the source holds 2097152"))
        );
    }

    #[test]
    fn every_copy_that_records_a_transaction_answers_with_it() {
        for (state, generation) in [
            (Mirror::Present { generation: 7 }, Some(7)),
            (Mirror::Diverged { generation: 8 }, Some(8)),
            (Mirror::Unreadable { generation: 9 }, Some(9)),
            (Mirror::Damaged, None),
            (Mirror::Foreign, None),
            (Mirror::OutsideDevice, None),
        ] {
            assert_eq!(state.generation(), generation, "{state:?}");
        }
    }

    #[test]
    fn a_filesystem_inside_a_partition_is_read_from_where_the_caller_says_it_begins() {
        // Every location is relative to the filesystem rather than to the source, so a base
        // shifts all of them — and the self-address check must be made against the offset
        // within the filesystem or a partition would look misplaced.
        const BASE: u64 = 1 << 20;
        let forge = Forge::new();
        let mut device = vec![0u8; BASE as usize];
        let mut source = forge.source();
        std::io::Read::read_to_end(&mut source, &mut device).expect("the forged device");
        let mut volume =
            Volume::open_with(std::io::Cursor::new(device), &OpenOptions::new().base(BASE))
                .expect("a filesystem a mebibyte into its source");
        assert!(matches!(volume.mirrors()[0], Mirror::Present { .. }));
        let root = volume.root_tree();
        assert_eq!(root.bytenr, ROOT_TREE_AT);
        volume
            .tree(root)
            .count_items()
            .expect("the root tree reads");
    }

    #[test]
    fn the_chunk_tree_is_read_through_the_bootstrap_and_completes_the_map() {
        // The bootstrap carries the system chunk and the chunk tree repeats it, so meeting it
        // again is the ordinary case rather than an overlap. What must not happen is the map
        // gaining a second entry for one address.
        let volume = Volume::open(Forge::new().source()).expect("a forged filesystem");
        assert_eq!(volume.chunk_map().len(), 1);
        let chunk = &volume.chunk_map().chunks()[0];
        assert_eq!(chunk.logical, CHUNK_LOGICAL);
        assert_eq!(chunk.copies.len(), 1);
        assert_ne!(
            chunk.copies[0], chunk.logical,
            "the mapping is not the identity"
        );
    }

    #[test]
    fn a_chunk_tree_that_moves_a_bootstrap_chunk_is_refused_strictly_and_recorded_leniently() {
        // The chunk tree repeats the bootstrap array's system chunk, and a repeated record is
        // held to say the same thing. Here it places the chunk's one copy 64 KiB further into
        // the device, which is a second answer for every address the chunk covers — the
        // bootstrap's answer is the one that read the chunk tree at all.
        let mut forge = Forge::new();
        forge.amend(CHUNK_TREE_AT, |block| {
            let item = ondisk::Item::read_from(&block[Header::SIZE..]).expect("the one item");
            let stripe_offset = Header::SIZE + item.offset as usize + Chunk::SIZE + 8;
            let moved = crate::bytes::get_u64(block, stripe_offset) + (64 << 10);
            block[stripe_offset..stripe_offset + 8].copy_from_slice(&moved.to_le_bytes());
        });
        assert!(
            matches!(
                Volume::open(forge.source()).err(),
                Some(ReadError::BootstrapConflict { logical }) if logical == CHUNK_LOGICAL
            ),
            "a strict open refuses two mappings of one chunk"
        );
        let lenient = Volume::open_with(
            forge.source(),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open keeps the bootstrap's mapping");
        assert_eq!(lenient.bootstrap_conflicts(), [CHUNK_LOGICAL]);
        assert_eq!(lenient.passed_deviations().findings().len(), 1);
        assert_eq!(lenient.chunk_map().len(), 1);
        assert_eq!(
            lenient.chunk_map().chunks()[0].copies,
            [super::super::forge::CHUNK_PHYSICAL]
        );

        // The control: the record the forge writes repeats the bootstrap's exactly, and is
        // neither refused nor recorded.
        let clean = Volume::open(Forge::new().source()).expect("the forged filesystem");
        assert!(clean.bootstrap_conflicts().is_empty());
    }

    use crate::btrfs::Reader;
    use crate::btrfs::forge::{
        CHUNK_LENGTH, CHUNK_PHYSICAL, FIRST_FREE_AT, GENERATION, LATER, LATER_ROOT_TREE_AT,
        NODE_SIZE, Sparse, chunk_item, leaf, node,
    };

    fn lenient() -> OpenOptions {
        OpenOptions::new().policy(ReadPolicy::Lenient)
    }

    /// Every path a walk of the filesystem gives, the root's first.
    fn paths(reader: &mut Reader<Sparse>) -> Vec<String> {
        let walked = reader.walk().expect("the tree walks");
        let text = |entry: crate::btrfs::WalkEntry| String::from_utf8(entry.path);
        walked
            .into_iter()
            .map(|entry| text(entry).expect("the fixtures' names are text"))
            .collect()
    }

    /// What a read has gone on past, as text.
    fn kept(volume: &Volume<Sparse>) -> Vec<String> {
        let findings = volume.passed_deviations().findings().iter();
        findings.map(|finding| finding.detail.clone()).collect()
    }

    /// What the first transaction of [`Forge::with_history`] left, and what the second did.
    const FIRST_TREE: [&str; 6] = ["", "/hello.txt", "/big", "/link", "/sub", "/sub/inner"];
    const LATER_TREE: [&str; 3] = ["", "/hello.txt", "/new"];

    #[test]
    fn a_superblock_keeps_the_roots_of_the_transactions_before_its_own() {
        let forge = Forge::with_history();
        let mut volume = Volume::open(forge.source()).expect("the newest state opens strictly");
        let held = volume.backup_roots().expect("the source reads");
        let said: Vec<_> = held
            .iter()
            .map(|root| (root.slot, root.backup.tree_root_gen, root.live, root.reads))
            .collect();
        // Two records were written and two are zeros, which are no record.
        assert_eq!(said, [(0, GENERATION, false, true), (1, LATER, true, true)]);
        assert_eq!(held[0].backup.tree_root, ROOT_TREE_AT);
        assert_eq!(held[1].backup.tree_root, LATER_ROOT_TREE_AT);

        // A root tree whose top block does not read is said not to, and asking keeps nothing.
        let mut damaged = Forge::with_history();
        damaged.break_checksum(ROOT_TREE_AT);
        let mut volume = Volume::open(damaged.source()).expect("the newest state opens strictly");
        let held = volume.backup_roots().expect("the source reads");
        assert_eq!(
            held.iter().map(|root| root.reads).collect::<Vec<_>>(),
            [false, true]
        );
        assert!(volume.passed_deviations().is_empty());
        assert!(volume.read_through().is_empty());

        // One written at another transaction than the record says is not the record's tree.
        let mut restamped = Forge::with_history();
        restamped.stamp(ROOT_TREE_AT, LATER);
        let mut volume = Volume::open(restamped.source()).expect("the newest state opens");
        let held = volume.backup_roots().expect("the source reads");
        assert!(!held[0].reads && held[1].reads);
    }

    #[test]
    fn a_filesystem_is_read_as_an_earlier_transaction_left_it_where_one_is_chosen() {
        let forge = Forge::with_history();
        let open = |options: &OpenOptions, root| Reader::open_at(forge.source(), options, root);

        // What a mount reads, and the superblock's own generation by its number, are one read.
        let mut plain = Reader::open(forge.source()).expect("the newest state opens strictly");
        assert_eq!(paths(&mut plain), LATER_TREE);
        let own = RootChoice::Generation(LATER);
        let mut by_number = open(&OpenOptions::new(), own).expect("the same read, strictly");
        assert_eq!(paths(&mut by_number), LATER_TREE);
        assert!(by_number.volume().earlier_root().is_none());
        assert!(by_number.volume().passed_deviations().is_empty());
        assert_eq!(by_number.volume().generation(), LATER);
        let as_mounted = RootChoice::AsMounted;
        let mut named = open(&OpenOptions::new(), as_mounted).expect("the same read");
        assert_eq!(paths(&mut named), LATER_TREE);

        // The transaction before it: the files it deleted are there, and the one it made is not.
        let earlier = RootChoice::Generation(GENERATION);
        let mut reader = open(&lenient(), earlier).expect("a lenient read opens it");
        assert_eq!(paths(&mut reader), FIRST_TREE);
        assert_eq!(reader.volume().generation(), GENERATION);
        assert_eq!(reader.volume().root_tree().bytenr, ROOT_TREE_AT);
        assert!(!reader.volume().chunks_as_mounted());
        let big = reader.lookup(b"/big").expect("the deleted file");
        assert_eq!(
            reader
                .read_data(&big)
                .expect("its content, held to its checksums"),
            [crate::btrfs::forge::DATA_BYTE; 4096]
        );
        let said = format!(
            "the filesystem is read as transaction {GENERATION} left it, by the backup root the \
             superblock keeps of it, and its newest state is transaction {LATER}'s"
        );
        assert_eq!(kept(reader.volume()), std::slice::from_ref(&said));
        // The totals are that transaction's.
        let usage = crate::tree::FsTree::usage(&mut reader).expect("the usage");
        let later = crate::tree::FsTree::usage(&mut plain).expect("the usage");
        assert_eq!(usage.free, later.free + 1);
        // A scan says the same of what it reads.
        let report = reader.scan();
        let scanned: Vec<_> = report
            .anomalies()
            .iter()
            .map(|f| f.detail.clone())
            .collect();
        assert_eq!(scanned, std::slice::from_ref(&said), "{scanned:?}");

        // The record gives the height of its root tree too.
        let mut taller = Forge::with_history();
        let below = FIRST_FREE_AT + 24 * NODE_SIZE as u64;
        let first = taller
            .source()
            .read_at(taller.physical(ROOT_TREE_AT), NODE_SIZE);
        taller.block(below, &first);
        taller.amend(below, |block| {
            let mut header = Header::read_from(block).expect("a header");
            header.bytenr = below;
            header.write_to(block);
        });
        let lowest = DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0);
        taller.block(
            ROOT_TREE_AT,
            &node(ROOT_TREE_AT, objectid::ROOT_TREE, 1, &[(lowest, below)]),
        );
        taller.amend_superblock(0, |sb| sb.backup_roots[0].tree_root_level = 1);
        let mut reader = Reader::open_at(taller.source(), &lenient(), earlier).expect("it opens");
        assert_eq!(reader.volume().root_tree().level, 1);
        assert_eq!(paths(&mut reader), FIRST_TREE);

        // A strict read answers for the state a mount reads and no other.
        let refused = open(&OpenOptions::new(), earlier)
            .map(|_| ())
            .expect_err("strict");
        assert!(
            matches!(refused, ReadError::EarlierRoot { generation, live }
                if generation == GENERATION && live == LATER),
            "{refused:?}"
        );
        assert_eq!(refused.to_string(), said);
    }

    #[test]
    fn a_generation_the_superblock_keeps_no_root_of_is_refused_by_name() {
        let mut forge = Forge::with_history();
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let options = OpenOptions::new().policy(policy);
            for asked in [1, GENERATION - 1, LATER + 1, u64::MAX] {
                let refused =
                    Volume::open_at(forge.source(), &options, RootChoice::Generation(asked))
                        .map(|_| ())
                        .expect_err("no record is of it");
                assert!(
                    matches!(&refused, ReadError::NoSuchGeneration { generation, live, held }
                        if *generation == asked && *live == LATER && held == &[GENERATION]),
                    "{refused:?}"
                );
            }
        }
        let asked = RootChoice::Generation(7);
        let refused = Volume::open_at(forge.source(), &lenient(), asked).map(|_| ());
        assert_eq!(
            refused.expect_err("no record is of it").to_string(),
            "the superblock, at transaction 9, keeps no backup root of transaction 7; it keeps \
             that of transaction 8"
        );

        // A record of a later transaction than the superblock's own is no state of it, and
        // neither is one naming no root tree.
        forge.amend_superblock(0, |sb| {
            sb.backup_roots[2] = sb.backup_roots[0];
            sb.backup_roots[2].tree_root_gen = LATER + 5;
            sb.backup_roots[3] = sb.backup_roots[0];
            sb.backup_roots[3].tree_root_gen = 3;
            sb.backup_roots[3].tree_root = 0;
            sb.backup_roots[0].tree_root_gen = 6;
        });
        for asked in [LATER + 5, 3] {
            let refused =
                Volume::open_at(forge.source(), &lenient(), RootChoice::Generation(asked))
                    .map(|_| ())
                    .expect_err("no state of the filesystem");
            assert!(
                matches!(&refused, ReadError::NoSuchGeneration { held, .. } if held == &[6]),
                "{refused:?}"
            );
        }
        // The ones it keeps are named in order, each once.
        forge.amend_superblock(0, |sb| {
            sb.backup_roots[2] = sb.backup_roots[0];
            sb.backup_roots[2].tree_root_gen = 4;
            sb.backup_roots[3] = sb.backup_roots[0];
        });
        let refused = Volume::open_at(forge.source(), &lenient(), RootChoice::Generation(5))
            .map(|_| ())
            .expect_err("no record is of it");
        assert!(
            matches!(&refused, ReadError::NoSuchGeneration { held, .. } if held == &[4, 6]),
            "{refused:?}"
        );
        let none = |held: &[u64]| ReadError::NoSuchGeneration {
            generation: 4,
            live: 9,
            held: held.to_vec(),
        };
        assert!(
            none(&[])
                .to_string()
                .ends_with("; it keeps none of an earlier one")
        );
        assert!(
            none(&[5, 6, 8])
                .to_string()
                .ends_with("; it keeps those of transactions 5, 6 and 8")
        );
    }

    #[test]
    fn an_earlier_root_whose_blocks_were_written_again_is_refused_where_a_read_reaches_them() {
        // The second transaction wrote over the first's root tree: the address holds a block
        // of the later one, which verifies and is not the tree the record names.
        let mut forge = Forge::with_history();
        forge.stamp(ROOT_TREE_AT, LATER);
        let earlier = RootChoice::Generation(GENERATION);
        let refused = Volume::open_at(forge.source(), &lenient(), earlier).map(|_| ());
        assert!(
            matches!(
                refused,
                Err(ReadError::WrongGeneration { logical, generation, expected })
                    if logical == ROOT_TREE_AT && generation == LATER && expected == GENERATION
            ),
            "{refused:?}"
        );
        // The newest state is no worse for it.
        Volume::open(forge.source()).expect("the newest state opens strictly");
    }

    #[test]
    fn an_earlier_roots_address_space_is_its_own_chunk_tree_where_that_reads() {
        // The record's chunk tree is read where it reads.
        let forge = Forge::with_history();
        let earlier = RootChoice::Generation(GENERATION);
        let volume = Volume::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        assert_eq!(volume.chunk_tree().bytenr, CHUNK_TREE_AT);
        assert!(!volume.chunks_as_mounted());

        // Where it names one that does not, the superblock's is the address space, and the
        // read keeps that.
        let lost = FIRST_FREE_AT + 20 * NODE_SIZE as u64;
        let mut forge = Forge::with_history();
        forge.amend_superblock(0, |sb| {
            sb.backup_roots[0].chunk_root = lost;
            sb.backup_roots[0].chunk_root_gen = GENERATION - 1;
        });
        let mut reader = Reader::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        assert!(reader.volume().chunks_as_mounted());
        assert_eq!(reader.volume().chunk_tree().bytenr, CHUNK_TREE_AT);
        assert_eq!(reader.volume().chunk_map().len(), 1);
        assert_eq!(paths(&mut reader), FIRST_TREE);
        let said = kept(reader.volume());
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(
            said[1],
            format!(
                "the chunk tree transaction {GENERATION} left does not read (tree block at \
                 {lost}: the checksum does not cover it), and the address space is read as the \
                 superblock's chunk tree maps it"
            )
        );
        let report = reader.scan();
        let scanned: Vec<_> = report
            .anomalies()
            .iter()
            .map(|f| f.detail.clone())
            .collect();
        assert_eq!(scanned, said);

        // A record naming the superblock's own chunk tree has no other to fall back to.
        let mut forge = Forge::with_history();
        forge.break_checksum(CHUNK_TREE_AT);
        let refused = Volume::open_at(forge.source(), &lenient(), earlier).map(|_| ());
        assert!(
            matches!(refused, Err(ReadError::BadChecksum { .. })),
            "{refused:?}"
        );

        // A chunk tree that reads and maps one address twice has added a chunk by the time it
        // is refused. The address space is the superblock's alone all the same.
        let twice = FIRST_FREE_AT + 21 * NODE_SIZE as u64;
        let (far, len) = (8 << 20, 64 << 10);
        let records = [
            chunk_item(CHUNK_LOGICAL, CHUNK_LENGTH, CHUNK_PHYSICAL),
            chunk_item(far, len, 512 << 10),
            chunk_item(far + len / 2, len, 640 << 10),
        ];
        let mut forge = Forge::with_history();
        forge.block(twice, &leaf(twice, objectid::CHUNK_TREE, &records));
        forge.amend_superblock(0, |sb| sb.backup_roots[0].chunk_root = twice);
        let mut reader = Reader::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        assert!(reader.volume().chunks_as_mounted());
        assert_eq!(reader.volume().chunk_map().len(), 1);
        assert_eq!(paths(&mut reader), FIRST_TREE);
        // The control: without the record that overlaps, that chunk tree is the address space,
        // at the height and the transaction the record gives for it.
        let below = twice + NODE_SIZE as u64;
        forge.block(below, &leaf(below, objectid::CHUNK_TREE, &records[..2]));
        let top = node(twice, objectid::CHUNK_TREE, 1, &[(records[0].0, below)]);
        forge.block(twice, &top);
        forge.stamp(twice, GENERATION - 1);
        forge.amend_superblock(0, |sb| {
            sb.backup_roots[0].chunk_root_gen = GENERATION - 1;
            sb.backup_roots[0].chunk_root_level = 1;
        });
        let reader = Reader::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        assert!(!reader.volume().chunks_as_mounted());
        assert_eq!(reader.volume().chunk_tree().bytenr, twice);
        assert_eq!(reader.volume().chunk_map().len(), 2);
    }

    /// A source that fails every read reaching the byte at `at`.
    struct FailsAt {
        inner: Sparse,
        at: u64,
    }

    impl Read for FailsAt {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let from = self.inner.stream_position()?;
            if (from..from + buf.len() as u64).contains(&self.at) {
                return Err(std::io::Error::other("the medium fails here"));
            }
            self.inner.read(buf)
        }
    }

    impl Seek for FailsAt {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(to)
        }
    }

    #[test]
    fn a_source_that_fails_under_an_earlier_chunk_tree_is_the_answer() {
        // The chunk tree the record names is one the source fails at. Whether it reads was not
        // found out, so the superblock's is not read in its place.
        let lost = FIRST_FREE_AT + 20 * NODE_SIZE as u64;
        let mut forge = Forge::with_history();
        forge.amend_superblock(0, |sb| sb.backup_roots[0].chunk_root = lost);
        let earlier = RootChoice::Generation(GENERATION);
        let failing = FailsAt {
            inner: forge.source(),
            at: forge.physical(lost) + 100,
        };
        let refused = Volume::open_at(failing, &lenient(), earlier).map(|_| ());
        assert!(matches!(refused, Err(ReadError::Io { .. })), "{refused:?}");
        // The control: the same record over a source that does not fail falls back.
        let opened = Volume::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        assert!(opened.chunks_as_mounted());
    }

    #[test]
    fn a_log_tree_is_of_the_newest_transaction_and_says_nothing_of_an_earlier_root() {
        let mut forge = Forge::with_history();
        forge.amend_superblock(0, |sb| sb.log_root = FIRST_FREE_AT + 30 * NODE_SIZE as u64);
        let plain = Reader::open_with(forge.source(), &lenient()).expect("it opens");
        let said = kept(plain.volume());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("holds a log tree"), "{said:?}");

        let earlier = RootChoice::Generation(GENERATION);
        let mut reader = Reader::open_at(forge.source(), &lenient(), earlier).expect("it opens");
        let said = kept(reader.volume());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the filesystem is read as transaction"),
            "{said:?}"
        );
        let report = reader.scan();
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
    }

    #[test]
    fn a_chosen_generation_is_read_through_the_newest_copy_of_the_superblock_alone() {
        // The newest copy names a root that does not read, and the first copy names one that
        // does. A read of what a mount reads takes the first copy. One asked for the newest
        // copy's generation by its number is asked for that state, and it does not read.
        let mut forge = Forge::of_size(TWO_MIRRORS);
        forge.amend_superblock(1, |sb| {
            sb.generation = 99;
            sb.root = CHUNK_LOGICAL;
        });
        Volume::open_with(forge.source(), &lenient()).expect("the first copy reads");
        let refused = Volume::open_at(forge.source(), &lenient(), RootChoice::Generation(99));
        assert!(
            matches!(refused.map(|_| ()), Err(ReadError::WrongGeneration { .. })),
            "the state asked for does not read"
        );
        // And the first copy's generation is not one the newest copy keeps a root of.
        let refused = Volume::open_at(
            forge.source(),
            &lenient(),
            RootChoice::Generation(GENERATION),
        );
        assert!(
            matches!(
                refused.map(|_| ()),
                Err(ReadError::NoSuchGeneration { live: 99, .. })
            ),
            "the ring asked is the newest copy's"
        );

        // Each copy keeps a root of one earlier transaction: the newest copy's does not read,
        // and the first copy's does. The one asked for is the newest copy's.
        let record = |tree_root| RootBackup {
            tree_root,
            tree_root_gen: GENERATION,
            chunk_root: CHUNK_TREE_AT,
            chunk_root_gen: GENERATION,
            ..RootBackup::default()
        };
        forge.amend_superblock(1, |sb| {
            sb.backup_roots[0] = record(CHUNK_LOGICAL + (60 << 12))
        });
        forge.amend_superblock(0, |sb| {
            sb.generation = LATER;
            sb.backup_roots[0] = record(ROOT_TREE_AT);
        });
        let asked = RootChoice::Generation(GENERATION);
        let refused = Volume::open_at(forge.source(), &lenient(), asked).map(|_| ());
        assert!(
            matches!(refused, Err(ReadError::BadChecksum { .. })),
            "{refused:?}"
        );
        // The control: with the newest copy gone, the first copy's record is the one read.
        forge.erase_superblock(1);
        let opened = Volume::open_at(forge.source(), &lenient(), asked).expect("it opens");
        assert_eq!(opened.root_tree().bytenr, ROOT_TREE_AT);
        assert_eq!(opened.superblock().generation, LATER);
    }
}
