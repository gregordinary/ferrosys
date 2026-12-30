//! Opening a container and reaching its objects: the live checkpoint, every object read and
//! verified, the object map, and the volumes it lists.
//!
//! This is the layer the volume view stands on. It knows about blocks, objects and trees, and
//! nothing about files.
//!
//! # What opening does, in order
//!
//! The procedure is the one Apple File System Reference gives on pp. 26-27, less the ephemeral
//! objects a reader has no use for. Those are read to decide whether macOS loads a checkpoint
//! (step 3 below), and their checksums are what is judged: one the source does not give passes
//! no checkpoint over.
//!
//! 1. Read block zero, a copy of the container superblock, for the block size and where the
//!    checkpoint descriptor area is. It may be stale; it is not the live superblock.
//! 2. Refuse a block size the format does not define, and a descriptor area that is a tree
//!    rather than a range, that is empty, that runs past the container's last block, or that is
//!    larger than [`MAX_DESCRIPTOR_BYTES`].
//! 3. Read every block of the descriptor area once, and take the container superblock with the
//!    highest transaction whose checksum covers it, whose checkpoint is whole, and which macOS
//!    loads. Whole is that the checkpoint-mapping blocks before it in the ring are as many as it
//!    says it has, each at its transaction, and each object of it records the identity it is
//!    written with. macOS 15, 26 and 27 load one whose space manager gives each free queue the
//!    node limit a container of its size is formatted with, though `fsck_apfs` passes another,
//!    and whose ephemeral objects, object map and volume superblocks each have a checksum that
//!    covers them (observed). Where every whole checkpoint reaches an object that does not
//!    verify, the newest of them is taken.
//!
//!    An incomplete newer checkpoint is passed over for the one before it, which is what the
//!    procedure prescribes after a write was cut short, and so is one recording another
//!    container's identifier than block zero's: block zero names the container. One passed over
//!    for damage may be the state the container was left in, so a strict open refuses to read
//!    another in its place, and a lenient one reads the one before and keeps the checkpoint
//!    passed over among the deviations it read past. [`CheckpointChoice::Newest`] takes the newest
//!    whole one whether macOS loads it or not, and is held to that in the same way.
//! 4. Refuse a live superblock carrying an incompatible feature this crate does not implement,
//!    Fusion among them, and under a strict policy one recording no format version.
//! 5. Read the container's object map, and through it each volume's superblock, setting aside
//!    one that cannot be read.
//!
//! # What makes bytes a container
//!
//! Detection and opening ask one question, answered in one place ([`is_container`]): block
//! zero's copy of the superblock parses at a block size the format defines, and either its
//! checksum covers it or the descriptor area it names holds a whole checkpoint. The second half
//! is what a lenient open of a container whose block zero alone is damaged reads through, so
//! detection claims every container a lenient open reads. Four bytes at offset 32 that spell
//! the signature are no answer by themselves: offset 32 of a FAT boot sector is its sector
//! count.
//!
//! # Block zero against the live checkpoint
//!
//! Block zero is written after a checkpoint when the container is unmounted cleanly, so it may
//! hold an older transaction than the live superblock and otherwise holds the same one
//! (reference p. 26). On every image macOS 15, 26 and 27 wrote, the two hold the same
//! transaction and the same bytes outside their check words and the counters at offset 984,
//! which an implementation updates as it writes. Opening holds the two to that and reports how
//! they stand as a [`BlockZero`]: the same, older, or one of the two ways neither copy can be
//! shown right from the image alone, the same transaction with other bytes or a newer
//! transaction than any whole checkpoint. The read follows the live superblock either way, and
//! a strict open refuses the last two. A newer transaction whose checkpoint opening passed over
//! for its space manager or for an object it reaches is neither: block zero holds the checkpoint
//! macOS does not load, and the live one is what macOS mounts. It is held to what step 3 says of
//! a checkpoint passed over.
//!
//! # What every object read checks
//!
//! A block whose checksum covers it can still be the wrong block, so every object is held
//! against what led to it: its type, its subtype where the caller knows one, how it is stored,
//! its identifier (a physical object's is its own address; a virtual one's is the identifier
//! looked up), and its transaction — no newer than the reference to it, and for a virtual
//! object exactly the transaction its map record names. All of these were observed to hold
//! for every object of every image macOS 15, 26 and 27 wrote.
//!
//! This module does I/O.

use std::io::{Read, Seek};
use std::sync::{Arc, OnceLock};

use crate::bad_ranges::{BadRange, Listed, RangesMet};
use crate::cache::BlockCache;
use crate::finding::{Deviation, PassedDeviations, Severity};
use crate::io::{Bounded, io_error, offset_of, read_exact_at};
use crate::unreached::LostSaid;
use crate::{Limits, OpenOptions, ReadPolicy};

use super::btree::{self, TreeRoot};
use super::geometry::{ChunkGeometry, QueueNodeLimits};
use super::ondisk::{
    CHECKPOINT_AREA_IS_TREE, COUNTERS, CRYPTO_GENERATION, CheckpointMap, CheckpointMapping,
    ContainerSuperblock, MAP_CRYPTO_CHANGING, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE, MapKey, MapValue,
    NodeFault, ObjectHeader, ObjectMap, ParseError, SpaceManager, Storage, VolumeSuperblock,
    container_incompat, kind, verify, volume_incompat,
};
use super::scan::{Anomaly, Category, classify};

/// Every container incompatible bit this crate reads a container carrying: the second format
/// version, the one macOS 10.13 and later implement (Apple File System Reference, p. 38), and
/// the only bit macOS 15, 26 and 27 were observed to set.
pub const SUPPORTED_CONTAINER_INCOMPAT: u64 = container_incompat::VERSION2;

/// Every volume incompatible bit this crate reads a volume carrying: case-insensitive and
/// normalization-insensitive names, the two kinds macOS formats, and keys rolled at least once.
/// Each kind of name has directory entries keyed by a hash of the name, which is the key form
/// this crate reads. macOS 14, 15, 26 and 27 set the rolled bit when they first encrypt a volume
/// and leave it set through every decryption after, and whether the volume is encrypted is its
/// own flag.
pub const SUPPORTED_VOLUME_INCOMPAT: u64 = volume_incompat::CASE_INSENSITIVE
    | volume_incompat::NORMALIZATION_INSENSITIVE
    | volume_incompat::ENCRYPTION_ROLLED;

/// What one checksum-covered block held, as an object. Every holder of one read shares it.
pub(crate) type Object = Arc<Block>;

/// The bytes of one block whose checksum covers them, and, where they are a tree's node, what
/// holding them to a node's rules found.
pub(crate) struct Block {
    bytes: Box<[u8]>,
    /// What [`btree`] found of the block as a node, once a descent has asked: holding a node
    /// passes over every byte of it, and the upper nodes of a tree are on the way to each of
    /// its records, so it is asked once of each read of a block.
    pub(crate) node: OnceLock<btree::Held>,
}

impl std::ops::Deref for Block {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

/// How much of the container's object blocks a container holds once read: 1 MiB, which at the
/// default 4 KiB block is 256 objects. A search passes through the same upper nodes of the same
/// few trees, and every object map lookup through its root.
const OBJECT_CACHE_BYTES: usize = 1 << 20;

/// How many answers of the object maps a container holds. A volume's tree asks its map for each
/// node a search steps down to, so the same few are asked for by every search.
const RESOLVED: usize = 4096;

/// What [`Container::resolve`] answered of one object, and what was asked.
#[derive(Clone, Copy)]
struct Resolved {
    /// The mapping tree searched, by its root and the newest transaction its root may record.
    map: (u64, u64),
    asked: MapKey,
    found: (MapKey, MapValue),
    /// How many objects the search looked at.
    looked_at: u64,
}

/// The answers of the object maps last found, each of an identifier in the one place it can be.
#[derive(Default)]
struct ResolvedAnswers(Vec<Option<Resolved>>);

impl ResolvedAnswers {
    /// The place an answer about `oid` is held in: nodes written together have identifiers next
    /// to each other, so those of one tree take places of their own.
    fn place(oid: u64) -> usize {
        (oid % RESOLVED as u64) as usize
    }

    /// What was found of `asked` in the mapping tree `map`, where it is still held.
    fn get(&self, map: (u64, u64), asked: MapKey) -> Option<Resolved> {
        let held = (*self.0.get(Self::place(asked.oid))?)?;
        (held.map == map && held.asked == asked).then_some(held)
    }

    /// Hold `answer`, in place of the one held there.
    fn put(&mut self, answer: Resolved) {
        if self.0.is_empty() {
            self.0.resize(RESOLVED, None);
        }
        self.0[Self::place(answer.asked.oid)] = Some(answer);
    }
}

/// One volume the container lists.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct VolumeEntry {
    /// Its slot in the container's list, which its superblock records as well.
    pub slot: usize,
    /// The virtual identifier of its superblock.
    pub oid: u64,
    /// The block its superblock was read from.
    pub address: u64,
    /// The superblock.
    pub superblock: VolumeSuperblock,
}

impl VolumeEntry {
    /// The volume's name, as the bytes are stored.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.superblock.name_bytes()
    }

    /// Why this crate does not read the volume, or [`None`] where it does: an encrypted
    /// volume or one whose encryption is being changed, a revert pending, an incompatible
    /// feature outside [`SUPPORTED_VOLUME_INCOMPAT`], or directory entries keyed without a
    /// hash.
    #[must_use]
    pub fn refusal(&self) -> Option<ReadError> {
        let sb = &self.superblock;
        if !sb.is_unencrypted() {
            return Some(ReadError::Encrypted { slot: self.slot });
        }
        // A change of encryption in progress leaves some of the volume's runs in the one form
        // and some in the other, whatever the volume's flags say.
        if sb.encryption_rolling_oid != 0 {
            return Some(ReadError::EncryptionChanging { slot: self.slot });
        }
        // A revert to a snapshot's transaction, or else to a superblock, is carried out when the
        // volume is mounted (reference p. 55), so what the superblock names is discarded then.
        if sb.revert_to_xid != 0 || sb.revert_to_superblock != 0 {
            return Some(ReadError::RevertPending { slot: self.slot });
        }
        let unknown = sb.incompatible_features & !SUPPORTED_VOLUME_INCOMPAT;
        if unknown != 0 {
            return Some(ReadError::UnsupportedFeatures {
                scope: "volume",
                bits: unknown,
                names: volume_incompat_names(unknown),
            });
        }
        if sb.incompatible_features
            & (volume_incompat::CASE_INSENSITIVE | volume_incompat::NORMALIZATION_INSENSITIVE)
            == 0
        {
            return Some(ReadError::UnhashedNames { slot: self.slot });
        }
        None
    }
}

/// A volume the container lists whose superblock could not be read, and why.
///
/// A container's volumes share nothing a read of one of them needs from another, so one whose
/// superblock is damaged is set aside rather than refusing the others: a read selecting it is
/// refused with this error, and a scan reports it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct UnreadableVolume {
    /// Its slot in the container's list.
    pub slot: usize,
    /// The virtual identifier the list records for its superblock.
    pub oid: u64,
    /// Why the superblock could not be read.
    pub error: ReadError,
}

/// What an object read expects of the object it reaches.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Expect {
    /// The object types acceptable here.
    pub(crate) kinds: &'static [u16],
    /// The subtype, where the caller knows one.
    pub(crate) subtype: Option<u16>,
    /// How the object is stored.
    pub(crate) storage: Storage,
    /// The identifier it must record as its own.
    pub(crate) oid: u64,
    /// The transaction it must record: at most this one, or exactly it.
    pub(crate) xid: Xid,
}

/// A transaction an object must record.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Xid {
    /// No newer than this one.
    AtMost(u64),
    /// Exactly this one.
    Exactly(u64),
}

/// A container opened over a seekable source.
///
/// ```no_run
/// use ferrosys::apfs::Container;
///
/// let container = Container::open(std::fs::File::open("disk.img")?)?;
/// for volume in container.volumes() {
///     println!("{}: {}", volume.slot, String::from_utf8_lossy(volume.name()));
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Container<R> {
    /// The source, ending where the caller's region does.
    src: Bounded<R>,
    base: u64,
    superblock: Box<ContainerSuperblock>,
    checkpoint_address: u64,
    object_map: ObjectMap,
    volumes: Vec<VolumeEntry>,
    unreadable: Vec<UnreadableVolume>,
    passed_over: Vec<PassedOver>,
    /// Why macOS does not load the live checkpoint, where the newest was asked for and it does not.
    not_loaded: Option<&'static str>,
    /// The transaction of the checkpoint macOS mounts, where another was chosen by its own.
    chosen_over: Option<u64>,
    /// Every container superblock of the descriptor area that verifies, newest first.
    checkpoints: Vec<KeptCheckpoint>,
    block_zero: BlockZero,
    policy: ReadPolicy,
    limits: Limits,
    cache: BlockCache<Object>,
    /// What the object maps answered. See [`resolve`](Self::resolve).
    resolved: ResolvedAnswers,
    /// The live checkpoint's mappings of its ephemeral objects, read when first asked for.
    ephemeral: Option<Arc<[CheckpointMapping]>>,
    /// The same mappings' identifiers and addresses, sorted, so finding the one naming an
    /// object is a search rather than a pass over them all — a free queue's tree asks once per
    /// node.
    ephemeral_by_oid: Option<Arc<[(u64, u64)]>>,
    /// The deviations the reads of this container, and of the volume read through it, met and
    /// went on past.
    passed: PassedDeviations,
    /// The bytes of the source that are not the medium's own, by the caller's list.
    listed: Listed,
    /// Whether the records a read rests on are held to that list. See [`ask`](Self::ask).
    asks: bool,
    /// The listed bytes that the read of a file's content in progress has rested on, beside the
    /// content itself. See [`begin_rests`](Self::begin_rests).
    rests: Option<RangesMet>,
    /// Whether a scan is reading. A scan reports what it meets, so nothing it reads past is
    /// kept beside what the caller's own reads did.
    scanning: bool,
    /// Which nodes a walk has gone on past. Boxed: every family's reader shares one enum, and
    /// a sound container has none.
    lost: Box<LostSaid>,
    /// How many objects reads have looked at, the ones the cache held among them: what choosing
    /// a checkpoint is charged by.
    looked_at: u64,
}

/// Where the key and the value of a tree's record were read from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Place {
    /// The block of the leaf that holds it.
    pub(crate) block: u64,
    /// Where in the block its key begins, and how long it is.
    pub(crate) key: (usize, usize),
    /// Where in the block its value begins, and how long it is.
    pub(crate) value: (usize, usize),
}

/// The listed ranges the records of a read are held to, for a visitor of a tree to ask while the
/// container is lent to the walk.
pub(crate) struct Asked {
    listed: Listed,
    block_size: u64,
}

impl Asked {
    /// What the record at `place` takes in of the ranges.
    pub(crate) fn record(&self, place: Place) -> Vec<BadRange> {
        if self.listed.is_empty() {
            return Vec::new();
        }
        let block = place.block.saturating_mul(self.block_size);
        [place.key, place.value]
            .into_iter()
            .flat_map(|(at, len)| {
                self.listed
                    .within(block.saturating_add(at as u64), len as u64)
            })
            .collect()
    }
}

/// Something the choice of a checkpoint rests on that was read from listed bytes.
struct Rest {
    /// What it is, in words.
    what: &'static str,
    /// The block it is in, or begins in.
    block: u64,
    /// The listed bytes.
    met: Vec<BadRange>,
    /// What follows from it, after the sentence that names it.
    then: String,
}

/// What a finding calls a block of a tree.
pub(crate) const TREE_BLOCK: &str = "a block of the tree";

/// What a finding ends on where a newer checkpoint than the one read may have been lost.
const NEWER_MISSING: &str = ", so a newer state of the container may be missing";

/// A container superblock in the descriptor area newer than the live one, which opening did not
/// take, and why.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct PassedOver {
    /// The block it is in.
    pub address: u64,
    /// The transaction it records.
    pub xid: u64,
    /// Why it is not live.
    pub reason: &'static str,
}

/// Which of a container's checkpoints is read.
///
/// A container keeps its last few checkpoints. macOS mounts the newest whole one unless that
/// reaches an object that does not verify or its space manager is one macOS refuses, and then
/// mounts the one before it. The files of the newest may read all the same: no file is read
/// through the space manager, the reaper or a free queue. Each of the others is an earlier state
/// of the container, as far as its blocks still hold what its transaction wrote:
/// [`Container::checkpoints`] lists them.
///
/// ```
/// # use ferrosys::ReadPolicy;
/// # use ferrosys::apfs::{CheckpointChoice, OpenOptions};
/// // The newest state, read leniently so the open goes ahead where macOS would not load it.
/// let options = OpenOptions::new()
///     .common(ferrosys::OpenOptions::new().policy(ReadPolicy::Lenient))
///     .checkpoint(CheckpointChoice::Newest);
/// # let _ = options;
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum CheckpointChoice {
    /// The checkpoint macOS mounts, and the newest whole one where it mounts none for the damage
    /// each of them reaches.
    #[default]
    AsMounted,
    /// The newest whole checkpoint, whether macOS loads it or not.
    ///
    /// Where macOS does not, a strict open refuses it as [`ReadError::CheckpointNotLoaded`], and
    /// a lenient one reads it and keeps that among the deviations it read past. What the damage
    /// reaches still fails: a container whose object map does not verify has no volume to read.
    /// A checkpoint that is not whole, as a write cut short leaves one, is passed over under
    /// either choice, and so is another container's.
    Newest,
    /// The whole checkpoint of this transaction, in the lower slot where two record it.
    ///
    /// The transaction of the checkpoint macOS mounts is the read [`AsMounted`](Self::AsMounted)
    /// gives. Another is a state macOS does not mount: a strict open refuses it as
    /// [`ReadError::CheckpointChosen`], and a lenient one reads it and keeps that among the
    /// deviations it read past. The volumes are the ones that checkpoint lists, and a volume's
    /// snapshots the ones it held then. An object a later transaction wrote again is refused as
    /// [`ReadError::WrongObject`] where a read reaches it. A transaction no whole checkpoint of
    /// the descriptor area records is [`ReadError::NoSuchCheckpoint`] under either policy.
    Transaction(u64),
}

/// One container superblock of the checkpoint descriptor area whose checksum covers it, and how
/// the checkpoint it ends stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct KeptCheckpoint {
    /// The block its superblock is in.
    pub address: u64,
    /// The transaction it records.
    pub xid: u64,
    /// Why the checkpoint is not a whole one of this container, or [`None`] where it is.
    pub broken: Option<&'static str>,
    /// Whether it is the checkpoint macOS mounts: the one [`CheckpointChoice::AsMounted`] reads.
    pub mounted: bool,
}

/// How block zero's copy of the container superblock stands to the live one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BlockZero {
    /// The same transaction, and the same bytes outside the check words and the counters.
    Current,
    /// An older transaction: the container was not unmounted cleanly after the live
    /// checkpoint was written.
    Older {
        /// The transaction block zero records.
        xid: u64,
    },
    /// The same transaction, and other bytes outside the check words and the counters.
    Differs {
        /// How many bytes differ.
        bytes: usize,
        /// The offset of the first.
        offset: usize,
        /// The field that offset is in.
        field: &'static str,
    },
    /// A newer transaction than any whole checkpoint in the descriptor area holds, so the
    /// checkpoint block zero was written after is not among them.
    Newer {
        /// The transaction block zero records.
        xid: u64,
    },
    /// A newer transaction than the live checkpoint's, that of a checkpoint opening passed over
    /// because an object it reaches does not verify, or because its space manager gives a free
    /// queue another node limit than a container of its size has. macOS does not load that
    /// checkpoint either, and mounts the live one.
    NotLoaded {
        /// The transaction block zero records.
        xid: u64,
    },
    /// A newer transaction than the checkpoint read, which was chosen by its transaction: block
    /// zero holds a later state of the container.
    Later {
        /// The transaction block zero records.
        xid: u64,
    },
    /// Its checksum does not cover it, so nothing it records is known to be what was written.
    Unverified,
}

impl BlockZero {
    /// Whether neither copy can be shown right: the same transaction with other bytes, a newer
    /// transaction than any whole checkpoint, or a block zero that does not verify.
    #[must_use]
    pub const fn disagrees(self) -> bool {
        matches!(
            self,
            BlockZero::Differs { .. } | BlockZero::Newer { .. } | BlockZero::Unverified
        )
    }
}

impl std::fmt::Display for BlockZero {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockZero::Current => write!(f, "block zero holds the live superblock"),
            BlockZero::Older { xid } => {
                write!(f, "block zero holds the superblock of transaction {xid}")
            }
            BlockZero::Differs {
                bytes,
                offset,
                field,
            } => write!(
                f,
                "block zero holds the live transaction and differs from the live superblock in \
                 {bytes} byte{}, the first at offset {offset} ({field})",
                if *bytes == 1 { "" } else { "s" }
            ),
            BlockZero::Newer { xid } => write!(
                f,
                "block zero holds transaction {xid}, which no whole checkpoint in the \
                 descriptor area holds"
            ),
            BlockZero::NotLoaded { xid } => write!(
                f,
                "block zero holds transaction {xid}, whose checkpoint macOS does not load"
            ),
            BlockZero::Later { xid } => write!(
                f,
                "block zero holds transaction {xid}, a later state than the checkpoint chosen"
            ),
            BlockZero::Unverified => write!(f, "block zero's checksum does not cover it"),
        }
    }
}

/// How an object differs from the one asked for where a later transaction than the checkpoint
/// read wrote it.
pub(crate) const WRITTEN_SINCE: &str = "an object written after the checkpoint read";

/// Why opening records a second whole checkpoint of the live one's transaction.
const SAME_TRANSACTION: &str = "another whole checkpoint records the same transaction";

/// Why a value that shapes the container is refused, where the format gives it no meaning.
const UNDEFINED: &str = "which the format does not define";

/// Why opening passes over a checkpoint recording another container's identifier than block
/// zero's.
pub(crate) const FOREIGN: &str = "it belongs to another container than block zero";

/// Why opening passes over a checkpoint whose space manager macOS does not load.
pub(crate) const QUEUE_LIMITS: &str =
    "its space manager gives a free queue another node limit than a container of its size has";

/// Why opening passes over a checkpoint an ephemeral object of which does not verify.
pub(crate) const EPHEMERAL_DAMAGED: &str = "an object its mapping blocks name does not verify";

/// Why opening passes over a checkpoint whose object map does not verify.
pub(crate) const OBJECT_MAP_DAMAGED: &str = "its object map does not verify";

/// Why opening passes over a checkpoint a volume of which has a superblock that does not verify.
pub(crate) const VOLUME_DAMAGED: &str = "the superblock of a volume it lists does not verify";

/// Whether `reason` is that an object the checkpoint reaches does not verify.
fn reaches_damage(reason: &str) -> bool {
    [EPHEMERAL_DAMAGED, OBJECT_MAP_DAMAGED, VOLUME_DAMAGED].contains(&reason)
}

/// Whether a checkpoint passed over for `reason` is one macOS does not load either, observed.
fn macos_passes_over(reason: &str) -> bool {
    reason == QUEUE_LIMITS || reaches_damage(reason)
}

/// The most bytes one open reads to choose a checkpoint, past the descriptor area: 64 MiB.
///
/// The checkpoints judged share it, newest first: the ephemeral objects of each, its object map,
/// and the superblocks of its volumes, every block looked at counted each time it is, held in
/// memory or not. A crafted descriptor area names thousands of checkpoints, each with as many
/// objects as its mapping blocks hold and a hundred volumes, and this is what keeps an open, and
/// detection, from reading them all. What is past it is taken as sound, and a scan reports it
/// where it is the live checkpoint's.
const MAX_JUDGED_BYTES: u64 = 64 << 20;

/// The most bytes of one ephemeral object this crate reads: the space manager of the largest
/// container the format describes lists a few thousand addresses.
const MAX_EPHEMERAL_BYTES: u64 = 16 << 20;

/// The most bytes of checkpoint descriptor area this crate reads: 16 MiB.
///
/// The area grows with the container. On every container macOS 15, 26 and 27 formatted at
/// 4 KiB, from 1 MiB to 16 TiB, it is 8 to 292 blocks, 1.2 MiB at the most, and on the 1 GiB
/// containers formatted at 8, 16 and 64 KiB it is 8 blocks. Its length is block zero's word,
/// which may be damaged, so this is what keeps an open, and detection, from reading as much of a
/// source as that word says.
pub(crate) const MAX_DESCRIPTOR_BYTES: u64 = 16 << 20;

/// Block zero's copy of the container superblock, parsed and held to the block sizes the format
/// defines, and the block's bytes at that size, verified or not.
///
/// # Errors
///
/// [`ReadError::NotApfs`] where the source is too short for block zero or block zero holds no
/// container superblock, and [`ReadError::BadGeometry`] for a block size the format does not
/// define.
fn read_block_zero<R: Read + Seek>(
    src: &mut R,
    base: u64,
) -> Result<(ContainerSuperblock, Vec<u8>), ReadError> {
    let short = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ReadError::NotApfs
        } else {
            ReadError::from(e)
        }
    };
    let head = read_exact_at(src, base, MIN_BLOCK_SIZE as usize).map_err(short)?;
    let first = ContainerSuperblock::read_from(&head).map_err(|_| ReadError::NotApfs)?;
    let block_size = first.block_size;
    if !block_size.is_power_of_two() || !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) {
        return Err(ReadError::BadGeometry {
            field: "block size",
            value: u64::from(block_size),
            why: UNDEFINED,
        });
    }
    let bytes = if block_size == MIN_BLOCK_SIZE {
        head
    } else {
        read_exact_at(src, base, block_size as usize).map_err(short)?
    };
    Ok((first, bytes))
}

/// Whether the bytes `base` bytes into `src` are an APFS container: block zero parses at a block
/// size the format defines, and its checksum covers it or the descriptor area it names holds a
/// whole checkpoint. Detection asks this, and it is what a lenient open reads through.
///
/// # Errors
///
/// [`ReadError::Io`] where the source fails other than by ending; an image too short for what
/// it names is an answer, `false`.
pub(crate) fn is_container<R: Read + Seek>(mut src: R, base: u64) -> Result<bool, ReadError> {
    let (first, block_zero) = match read_block_zero(&mut src, base) {
        Ok(found) => found,
        Err(ReadError::Io { kind, message }) => return Err(ReadError::Io { kind, message }),
        Err(_) => return Ok(false),
    };
    if verify(&block_zero) {
        return Ok(true);
    }
    let options = OpenOptions::new().policy(ReadPolicy::Lenient);
    // Detection has bounded the source already, so this adds no end of its own.
    let mut container = Container::unread(Bounded::new(src, base, None), base, first, &options);
    match container.find_checkpoint(CheckpointChoice::AsMounted) {
        Ok(_) => Ok(true),
        Err(ReadError::Io { kind, message }) => Err(ReadError::Io { kind, message }),
        Err(_) => Ok(false),
    }
}

/// Where the counters a container superblock keeps begin and end: bytes an implementation
/// updates as it writes, which block zero and the live superblock need not share.
const COUNTERS_AT: std::ops::Range<usize> = 984..984 + 8 * COUNTERS;

/// The fields of a container superblock by where they begin (reference pp. 27-36), and the
/// rest of the block after them.
const SUPERBLOCK_FIELDS: &[(usize, &str)] = &[
    (0, "the check words"),
    (8, "the object identifier"),
    (16, "the transaction"),
    (24, "the object type"),
    (32, "the signature"),
    (36, "the block size"),
    (40, "the block count"),
    (48, "the compatible features"),
    (56, "the read-only compatible features"),
    (64, "the incompatible features"),
    (72, "the container identifier"),
    (88, "the next object identifier"),
    (96, "the next transaction"),
    (104, "the checkpoint areas"),
    (152, "the space manager"),
    (160, "the object map"),
    (168, "the reaper"),
    (176, "the test type"),
    (180, "the maximum volume count"),
    (184, "the volume list"),
    (COUNTERS_AT.start, "the counters"),
    (COUNTERS_AT.end, "the blocked-out range"),
    (1256, "the eviction mapping tree"),
    (1264, "the container flags"),
    (1272, "the boot driver"),
    (1280, "the Fusion identifier"),
    (1296, "the keybag"),
    (1312, "the ephemeral information"),
    (1344, "the test object"),
    (1352, "the Fusion middle tree"),
    (1360, "the Fusion cache state"),
    (1368, "the Fusion cache"),
    (1384, "the newest mounted version"),
    (1392, "the media keybag"),
    (ContainerSuperblock::SIZE, "the rest of the block"),
];

/// The field of a container superblock offset `offset` is in.
fn superblock_field(offset: usize) -> &'static str {
    SUPERBLOCK_FIELDS
        .iter()
        .take_while(|(start, _)| *start <= offset)
        .last()
        .map_or("the check words", |(_, name)| name)
}

/// How block zero's bytes stand to the live superblock's, both verified.
fn compare_block_zero(block_zero: &[u8], live: &[u8]) -> BlockZero {
    let xid = |b: &[u8]| ObjectHeader::read_from(b).map_or(0, |h| h.xid);
    let (zero, current) = (xid(block_zero), xid(live));
    if zero < current {
        return BlockZero::Older { xid: zero };
    }
    if zero > current {
        return BlockZero::Newer { xid: zero };
    }
    let mut differing = (8..block_zero.len().min(live.len()))
        .filter(|at| !COUNTERS_AT.contains(at) && block_zero[*at] != live[*at]);
    let Some(offset) = differing.next() else {
        return BlockZero::Current;
    };
    BlockZero::Differs {
        bytes: 1 + differing.count(),
        offset,
        field: superblock_field(offset),
    }
}

impl<R: Read + Seek> Container<R> {
    /// Open the container at the start of `src`, strictly, with the default limits.
    ///
    /// # Errors
    ///
    /// See [`open_with`](Self::open_with).
    pub fn open(src: R) -> Result<Self, ReadError> {
        Self::open_with(src, &OpenOptions::new())
    }

    /// Open the container `options.base` bytes into `src`.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotApfs`] where block zero holds no container superblock;
    /// [`ReadError::BadGeometry`] for a block size or checkpoint area this crate does not read,
    /// and under [`ReadPolicy::Strict`] for a container recording no format version;
    /// [`ReadError::UnsupportedFeatures`] for an incompatible bit outside
    /// [`SUPPORTED_CONTAINER_INCOMPAT`]; [`ReadError::UnsupportedCheckpoint`] for a checkpoint
    /// area described by a tree; [`ReadError::NoCheckpoint`] where no superblock in the
    /// descriptor area verifies with a whole checkpoint, or every one that does is passed over,
    /// as of another container or geometry; under [`ReadPolicy::Strict`],
    /// [`ReadError::BadChecksum`] where block zero does not verify,
    /// [`ReadError::BlockZeroDisagrees`] where it and the live superblock cannot both be right,
    /// [`ReadError::CheckpointPassedOver`] where a checkpoint passed over for damage may be the
    /// container's newest state, which a lenient open reads the one before and keeps among the
    /// deviations it reads past, and [`ReadError::SourceEnds`] where the source holds
    /// fewer blocks than the container records, which a lenient open keeps among the deviations
    /// it reads past; and whatever reading the object map fails on, which under
    /// a strict policy is a read of every node of it. A volume superblock that cannot be read is
    /// no error here, short of the source failing: it is one of
    /// [`unreadable_volumes`](Self::unreadable_volumes).
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        Self::open_at(src, options, CheckpointChoice::AsMounted)
    }

    /// [`open_with`](Self::open_with), at the checkpoint `checkpoint` chooses.
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with); and under [`ReadPolicy::Strict`],
    /// [`ReadError::CheckpointNotLoaded`] where [`CheckpointChoice::Newest`] takes a checkpoint
    /// macOS does not load, and [`ReadError::CheckpointChosen`] where
    /// [`CheckpointChoice::Transaction`] takes another than the one macOS mounts, each of which a
    /// lenient open keeps among the deviations it reads past. Under either policy,
    /// [`ReadError::NoSuchCheckpoint`] where no whole checkpoint records the transaction chosen.
    pub fn open_at(
        src: R,
        options: &OpenOptions,
        checkpoint: CheckpointChoice,
    ) -> Result<Self, ReadError> {
        let base = options.base;
        let mut src = Bounded::new(src, base, options.len);
        let (first, block_zero) = read_block_zero(&mut src, base)?;
        let mut container = Self::unread(src, base, first, options);
        // It names the container and where its checkpoints are. Where its checksum does not cover
        // it, any byte of it may be why.
        let held = if verify(&block_zero) {
            ContainerSuperblock::SIZE
        } else {
            block_zero.len()
        };
        container.hold_object("block zero's superblock", Category::Checkpoint, 0, held)?;
        if !verify(&block_zero) && options.policy == ReadPolicy::Strict {
            return Err(ReadError::BadChecksum {
                object: "container superblock",
                block: 0,
            });
        }
        let live = container.find_checkpoint(checkpoint)?;
        container.check_live()?;
        // A source shorter than the container is what every read of it past the source's end
        // meets: a strict open refuses it here, whatever the rest of the container holds, and
        // a lenient one keeps it, as the scan reports it.
        if let Some((block, short)) = container.short_source()? {
            if container.policy.is_fatal(short.severity) {
                return Err(ReadError::SourceEnds { block });
            }
            container.keep(&short);
        }
        if verify(&block_zero) {
            container.block_zero = compare_block_zero(&block_zero, &live);
            if let BlockZero::Newer { xid } = container.block_zero
                && container
                    .passed_over
                    .iter()
                    .any(|passed| passed.xid == xid && macos_passes_over(passed.reason))
            {
                container.block_zero = BlockZero::NotLoaded { xid };
            }
            // Block zero is of a later state than a checkpoint chosen by its transaction.
            if let BlockZero::Newer { xid } = container.block_zero
                && container.chosen_over.is_some()
            {
                container.block_zero = BlockZero::Later { xid };
            }
        }
        if container.block_zero.disagrees() {
            // Where a strict open stops, so what a lenient one keeps.
            let err = ReadError::BlockZeroDisagrees {
                block_zero: container.block_zero,
                live: container.xid(),
            };
            container.pass(Severity::Integrity, None, err)?;
        }
        container.hold_passed_over()?;
        if let Some(err) = container.not_loaded_error() {
            container.pass(Severity::Integrity, None, err)?;
        }
        if let Some(err) = container.chosen_error() {
            container.pass(Severity::Integrity, None, err)?;
        }
        container.read_object_map()?;
        container.read_volumes()?;
        Ok(container)
    }

    /// A container over `src` of which only block zero, `first`, has been read: its superblock
    /// stands in for the live one until the descriptor area is.
    fn unread(
        src: Bounded<R>,
        base: u64,
        first: ContainerSuperblock,
        options: &OpenOptions,
    ) -> Self {
        let block_size = first.block_size as usize;
        Self {
            src,
            base,
            superblock: Box::new(first),
            checkpoint_address: 0,
            object_map: empty_map(),
            volumes: Vec::new(),
            unreadable: Vec::new(),
            passed_over: Vec::new(),
            not_loaded: None,
            chosen_over: None,
            checkpoints: Vec::new(),
            block_zero: BlockZero::Unverified,
            policy: options.policy,
            limits: options.limits,
            cache: BlockCache::within(OBJECT_CACHE_BYTES, block_size, 64),
            resolved: ResolvedAnswers::default(),
            ephemeral: None,
            ephemeral_by_oid: None,
            passed: PassedDeviations::new(),
            listed: Listed::of(options),
            asks: true,
            rests: None,
            looked_at: 0,
            scanning: false,
            lost: Box::default(),
        }
    }

    /// The live container superblock: the newest whole checkpoint's.
    #[must_use]
    pub fn superblock(&self) -> &ContainerSuperblock {
        &self.superblock
    }

    /// The block the live superblock was read from, in the checkpoint descriptor area.
    #[must_use]
    pub fn checkpoint_address(&self) -> u64 {
        self.checkpoint_address
    }

    /// The transaction of the live checkpoint: the newest state every read here sees.
    #[must_use]
    pub fn xid(&self) -> u64 {
        self.superblock.header.xid
    }

    /// Bytes in every block of the container.
    #[must_use]
    pub fn block_size(&self) -> u32 {
        self.superblock.block_size
    }

    /// Every volume the container lists whose superblock was read, in slot order.
    #[must_use]
    pub fn volumes(&self) -> &[VolumeEntry] {
        &self.volumes
    }

    /// Every volume the container lists whose superblock could not be read, in slot order.
    #[must_use]
    pub fn unreadable_volumes(&self) -> &[UnreadableVolume] {
        &self.unreadable
    }

    /// Container superblocks in the descriptor area newer than the live one that opening passed
    /// over, newest first — the record of a checkpoint a write did not finish, of another
    /// container's, or of one macOS does not load, for its space manager or for an object it
    /// reaches that does not verify — and any other whole checkpoint of the live one's
    /// transaction.
    #[must_use]
    pub fn passed_over(&self) -> &[PassedOver] {
        &self.passed_over
    }

    /// Why macOS does not load the live checkpoint, where the container was opened with
    /// [`CheckpointChoice::Newest`] and macOS does not; [`None`] otherwise.
    #[must_use]
    pub fn not_loaded(&self) -> Option<&'static str> {
        self.not_loaded
    }

    /// The transaction of the checkpoint macOS mounts, where the container was opened with
    /// [`CheckpointChoice::Transaction`] at another; [`None`] otherwise.
    #[must_use]
    pub fn chosen_over(&self) -> Option<u64> {
        self.chosen_over
    }

    /// Every container superblock of the checkpoint descriptor area whose checksum covers it,
    /// newest first: the states the container keeps, and for each whether its checkpoint is
    /// whole and whether macOS mounts it. The one read is at
    /// [`checkpoint_address`](Self::checkpoint_address).
    #[must_use]
    pub fn checkpoints(&self) -> &[KeptCheckpoint] {
        &self.checkpoints
    }

    /// The live checkpoint as one chosen by its transaction over the one macOS mounts, where
    /// [`chosen_over`](Self::chosen_over) says it is.
    fn chosen_error(&self) -> Option<ReadError> {
        self.chosen_over.map(|mounted| ReadError::CheckpointChosen {
            block: self.checkpoint_address,
            xid: self.xid(),
            mounted,
        })
    }

    /// The live checkpoint as one macOS does not load, where [`not_loaded`](Self::not_loaded)
    /// says it is.
    fn not_loaded_error(&self) -> Option<ReadError> {
        self.not_loaded
            .map(|reason| ReadError::CheckpointNotLoaded {
                block: self.checkpoint_address,
                xid: self.xid(),
                reason,
            })
    }

    /// How block zero's copy of the container superblock stands to the live one.
    #[must_use]
    pub fn block_zero(&self) -> BlockZero {
        self.block_zero
    }

    /// How strictly the container is being read.
    #[must_use]
    pub fn policy(&self) -> ReadPolicy {
        self.policy
    }

    /// How many bytes of the source lie at and after the container's start, as far as the
    /// caller's region runs where it named one.
    pub(crate) fn source_bytes(&mut self) -> Result<u64, ReadError> {
        let end = self.src.seek(std::io::SeekFrom::End(0))?;
        Ok(end.saturating_sub(self.base))
    }

    /// The live superblock recording more blocks than the source holds from where the
    /// container begins, as the deviation it is, with the first block the source does not hold
    /// whole; [`None`] where the source holds every block. The blocks past the source's end are
    /// blocks the container counts on and does not have, as btrfs reports a device shorter than
    /// it describes.
    pub(crate) fn short_source(&mut self) -> Result<Option<(u64, Anomaly)>, ReadError> {
        let (count, size) = (self.superblock.block_count, self.superblock.block_size);
        let bytes = u128::from(count) * u128::from(size);
        let have = self.source_bytes()?;
        if u128::from(have) >= bytes {
            return Ok(None);
        }
        let short = Anomaly {
            category: Category::Checkpoint,
            severity: Severity::Structural,
            block: Some(self.checkpoint_address),
            inode: None,
            detail: format!(
                "the container records {count} blocks, {bytes} bytes, and the source holds \
                 {have} from where the container begins"
            ),
        };
        Ok(Some((have / u64::from(size), short)))
    }

    /// Read from here on under `policy`.
    pub(crate) fn set_policy(&mut self, policy: ReadPolicy) {
        self.policy = policy;
    }

    /// Read from here on as a scan does, which reports what it reads past, or as a caller does,
    /// whose reads keep it.
    pub(crate) fn set_scanning(&mut self, scanning: bool) {
        self.scanning = scanning;
    }

    /// The bytes of the source that are not the medium's own, by the caller's list.
    pub(crate) fn listed(&self) -> &Listed {
        &self.listed
    }

    /// Whether a read is to judge what it reads past: a strict one refuses it, and a caller's
    /// lenient one keeps it. A scan reports it from a pass of its own, so its reads need not.
    pub(crate) fn judges(&self) -> bool {
        !self.scanning || self.policy.is_fatal(Severity::Conformance)
    }

    /// The deviations the reads so far met and went on past.
    pub(crate) fn passed_deviations(&self) -> &PassedDeviations {
        &self.passed
    }

    /// The same account, for a read above this one to add to.
    pub(crate) fn passed_deviations_mut(&mut self) -> &mut PassedDeviations {
        &mut self.passed
    }

    /// Whether the caller listed any bytes of the source as not the medium's own, and a read is
    /// held to that. A scan is of the container as it stands, and asks nothing of the list.
    pub(crate) fn lists_bad_ranges(&self) -> bool {
        !self.scanning && !self.listed.is_empty()
    }

    /// Set whether the records a read rests on are held to the listed ranges, answering whether
    /// they were. They are not for a read that only checks one record against another, and hands
    /// back nothing that rests on what it read.
    pub(crate) fn ask(&mut self, asks: bool) -> bool {
        std::mem::replace(&mut self.asks, asks)
    }

    /// `read`, holding no record it reads to the listed ranges.
    pub(crate) fn unasked<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        let asks = self.ask(false);
        let out = read(self);
        self.ask(asks);
        out
    }

    /// `read`, with the listed ranges put aside and handed to it: for what looks at more of the
    /// container than the read in progress rests on, and says itself what of it matters.
    fn with_list_aside<T>(&mut self, read: impl FnOnce(&mut Self, &Listed) -> T) -> T {
        let listed = std::mem::replace(&mut self.listed, Listed::none());
        let out = read(self, &listed);
        self.listed = listed;
        out
    }

    /// Whether the records of the read in progress are held to any listed range.
    pub(crate) fn asking(&self) -> bool {
        self.asks && self.lists_bad_ranges()
    }

    /// The listed ranges that the records of the read in progress are held to: none of them where
    /// nothing is asked.
    pub(crate) fn asked(&self) -> Asked {
        Asked {
            listed: if self.asking() {
                self.listed.clone()
            } else {
                Listed::none()
            },
            block_size: u64::from(self.block_size()),
        }
    }

    /// What the `len` bytes beginning `skip` bytes into block `block` take in of the listed
    /// ranges, where the read in progress asks.
    pub(crate) fn listed_within(&self, block: u64, skip: u64, len: u64) -> Vec<BadRange> {
        if !self.asking() {
            return Vec::new();
        }
        self.listed
            .within(self.place_of(block, skip), len)
            .collect()
    }

    /// Hold the `len` bytes beginning `skip` bytes into block `block`, which are a file's from
    /// byte `place` on, to the listed ranges.
    pub(crate) fn hold_content(
        &mut self,
        block: u64,
        skip: u64,
        len: u64,
        place: u64,
    ) -> Result<(), ReadError> {
        let at = self.place_of(block, skip);
        Ok(self
            .passed
            .hold_content(self.policy, &self.listed, at, len, place)?)
    }

    /// Hold the `len` bytes of a file from `place` on, which are made from bytes that took in
    /// `met` of the listed ranges, or found by them. `what` is what was read there, in words.
    pub(crate) fn hold_made(
        &mut self,
        what: &'static str,
        met: Vec<BadRange>,
        place: u64,
        len: u64,
    ) -> Result<(), ReadError> {
        Ok(self.passed.hold_made(self.policy, what, met, place, len)?)
    }

    /// Begin a read of a file's content, keeping from here on which listed bytes it rests on
    /// beside the content itself: what the zeros that stand for the content are owed to, where
    /// the read fails.
    pub(crate) fn begin_rests(&mut self) {
        self.rests = self.lists_bad_ranges().then(RangesMet::new);
    }

    /// The listed bytes that the read [`begin_rests`](Self::begin_rests) began has rested on.
    pub(crate) fn end_rests(&mut self) -> Vec<BadRange> {
        self.rests
            .take()
            .map_or_else(Vec::new, |met| met.iter().collect())
    }

    /// Keep `met` among the listed bytes the read of content in progress rests on.
    pub(crate) fn rest_on(&mut self, met: &[BadRange]) {
        if let Some(rests) = &mut self.rests {
            for range in met {
                rests.add(range);
            }
        }
    }

    /// Hold a record the read in progress rests on, `what` in words, to having been read from
    /// none of the listed bytes, where `met` are those it was read from. Refused under a policy
    /// that refuses damage, and otherwise kept as a deviation of `category` at `block` or `inode`,
    /// which `detail` words from the refusal.
    pub(crate) fn hold_listed(
        &mut self,
        what: &'static str,
        met: &[BadRange],
        (category, block, inode): (Category, Option<u64>, Option<u64>),
        detail: impl FnOnce(&ReadError) -> String,
    ) -> Result<(), ReadError> {
        if met.is_empty() {
            return Ok(());
        }
        self.rest_on(met);
        let unit = self.block_size();
        let described = |err: &ReadError| Anomaly {
            category,
            severity: classify(err).1,
            block,
            inode,
            detail: detail(err),
        };
        self.passed
            .hold_listed(self.policy, what, met, described, unit)
    }

    /// Hold the first `len` bytes of the object at block `block`, `what` in words, to the listed
    /// ranges.
    pub(crate) fn hold_object(
        &mut self,
        what: &'static str,
        category: Category,
        block: u64,
        len: usize,
    ) -> Result<(), ReadError> {
        let met = self.listed_within(block, 0, len as u64);
        self.hold_listed(
            what,
            &met,
            (category, Some(block), None),
            ToString::to_string,
        )
    }

    /// Hold `met`, the listed bytes of the node at `block`, as what a read of the tree called
    /// `tree`, where that is known, rests on.
    fn hold_node(
        &mut self,
        tree: Option<&'static str>,
        block: u64,
        met: &[BadRange],
    ) -> Result<(), ReadError> {
        self.hold_listed(
            TREE_BLOCK,
            met,
            (Category::Tree, Some(block), None),
            |err| {
                let named = tree.map_or_else(String::new, |tree| format!("{tree}: "));
                format!("{named}{err}, so records of the tree may be missing")
            },
        )
    }

    /// Hold the node at `block`, of the tree called `tree`, to the listed ranges in each of
    /// `parts`, where each begins and how long it is: what of it a read rests on. A node with a
    /// listed byte in one is named by all of its listed bytes, so that it is named once.
    pub(crate) fn hold_parts(
        &mut self,
        tree: &'static str,
        block: u64,
        parts: &[(usize, usize)],
    ) -> Result<(), ReadError> {
        if !self.asking() {
            return Ok(());
        }
        let at = self.place_of(block, 0);
        let rests = parts.iter().any(|&(skip, len)| {
            let mut met = self
                .listed
                .within(at.saturating_add(skip as u64), len as u64);
            met.next().is_some()
        });
        if !rests {
            return Ok(());
        }
        let met = self.listed_within(block, 0, u64::from(self.block_size()));
        self.hold_node(Some(tree), block, &met)
    }

    /// `fault`, which the object at `block` was refused for. One in the listed ranges is named by
    /// them as well, whatever the read asks: under a policy that refuses damage, they are the
    /// refusal. `what` is what the object is, in words.
    pub(crate) fn refuse(&mut self, what: &'static str, block: u64, fault: ReadError) -> ReadError {
        if !self.lists_bad_ranges()
            || matches!(fault, ReadError::Io { .. } | ReadError::BadRange(_))
        {
            return fault;
        }
        let len = u64::from(self.block_size());
        let met: Vec<BadRange> = self.listed.within(self.place_of(block, 0), len).collect();
        let held = if what == TREE_BLOCK {
            self.hold_node(None, block, &met)
        } else {
            let at = (Category::Tree, Some(block), None);
            self.hold_listed(what, &met, at, ToString::to_string)
        };
        held.err().unwrap_or(fault)
    }

    /// How far into the container the byte `skip` bytes into block `block` is.
    fn place_of(&self, block: u64, skip: u64) -> u64 {
        block
            .saturating_mul(u64::from(self.block_size()))
            .saturating_add(skip)
    }

    /// A deviation of `severity` the read in progress met, concerning `inode` where it concerns
    /// one: an error where the policy refuses it, and otherwise one the read goes on past and
    /// keeps.
    pub(crate) fn pass(
        &mut self,
        severity: Severity,
        inode: Option<u64>,
        err: ReadError,
    ) -> Result<(), ReadError> {
        self.pass_then(severity, inode, err, "")
    }

    /// [`pass`](Self::pass), with `then` after the deviation's own sentence: what the read does
    /// in place of what the deviation keeps from it.
    pub(crate) fn pass_then(
        &mut self,
        severity: Severity,
        inode: Option<u64>,
        err: ReadError,
        then: &str,
    ) -> Result<(), ReadError> {
        let detail = format!("{err}{then}");
        self.pass_as(severity, inode, err, detail)
    }

    /// [`pass`](Self::pass), for a deviation of the entry at `path`: what is kept names the path
    /// as well, so an entry the read passes over and hands out to no one is named all the same.
    pub(crate) fn pass_named(
        &mut self,
        severity: Severity,
        inode: Option<u64>,
        err: ReadError,
        path: &[u8],
    ) -> Result<(), ReadError> {
        let detail = format!("{}: {err}", crate::escape::printable(path));
        self.pass_as(severity, inode, err, detail)
    }

    /// [`pass`](Self::pass), keeping `detail` as what the deviation says.
    fn pass_as(
        &mut self,
        severity: Severity,
        inode: Option<u64>,
        err: ReadError,
        detail: String,
    ) -> Result<(), ReadError> {
        if self.policy.is_fatal(severity) {
            return Err(err);
        }
        let (category, _, block) = classify(&err);
        self.keep(&Anomaly {
            category,
            severity,
            block,
            inode,
            detail,
        });
        Ok(())
    }

    /// Whether a walk goes on past `fault`, which reading a node below a tree's root met: where
    /// the fault is of one block and the policy reads on past it.
    pub(crate) fn passes_lost(&self, fault: &ReadError) -> bool {
        let of_a_block = matches!(
            fault,
            ReadError::BadChecksum { .. }
                | ReadError::BadNode { .. }
                | ReadError::BadTree { .. }
                | ReadError::WrongObject { .. }
                | ReadError::SourceEnds { .. }
        );
        of_a_block && !self.policy.is_fatal(classify(fault).1)
    }

    /// Keep a node of the tree `tree`, in words, that a walk went on past: `fault` is of the node
    /// itself, or of a node of the object map that leads to it. Its parent records its first
    /// key, a record of object `first`, and the one of the node after it, a record of object
    /// `after`, where there is one: the records between them are the ones left out. `within` is
    /// the read's own account of it.
    pub(crate) fn pass_lost(
        &mut self,
        tree: &'static str,
        fault: &ReadError,
        (first, after): (u64, Option<u64>),
        within: &btree::Within<'_>,
    ) {
        let objects = match after {
            Some(after) if after == first => format!("object {first}"),
            Some(after) => format!("objects {first} to {after}"),
            None => format!("object {first} and those after it"),
        };
        let (category, severity, block) = classify(fault);
        if let Some(block) = block
            && self.lost.said_before(block, self.limits.max_findings)
        {
            return;
        }
        let node =
            format!("{fault}; the records it held or led to in {tree}, of {objects}, are left out");
        self.keep(&Anomaly {
            category,
            severity,
            block,
            inode: within.inode,
            detail: (within.said)(&node),
        });
    }

    /// Keep the name at `path`, which leads to `inode`, a record in a node that `fault` says
    /// does not read: a walk leaves the name out and goes on. `below` says that the name is a
    /// directory's.
    pub(crate) fn pass_lost_name(
        &mut self,
        inode: Option<u64>,
        fault: &ReadError,
        (path, below): (&[u8], bool),
    ) {
        let (category, severity, block) = classify(fault);
        self.keep(&Anomaly {
            category,
            severity,
            block,
            inode,
            detail: format!(
                "{}: {fault}; {}",
                crate::escape::printable(path),
                crate::walk::name_left_out(below)
            ),
        });
    }

    /// Whether a walk that goes on past a node says so only of a node no walk has gone on past
    /// before, and what that was set to: for a pass over a whole tree after the reads that
    /// said, of each node they met, whose records it held.
    pub(crate) fn say_lost_once(&mut self, once: bool) -> bool {
        std::mem::replace(&mut self.lost.once, once)
    }

    /// Keep that the root directory's inode is a record in a node that `fault` says does not
    /// read, so that no path of the volume leads anywhere.
    pub(crate) fn pass_lost_root(&mut self, inode: u64, fault: &ReadError) {
        let (category, severity, block) = classify(fault);
        self.keep(&Anomaly {
            category,
            severity,
            block,
            inode: Some(inode),
            detail: format!(
                "{fault}; the root directory's inode is in it, so no path reaches a file"
            ),
        });
    }

    /// Keep that the top node of the file-system tree is one that `fault` says does not read,
    /// so that no inode of the volume is found by a pass over the tree.
    pub(crate) fn pass_lost_top(&mut self, fault: &ReadError) {
        let (category, severity, block) = classify(fault);
        self.keep(&Anomaly {
            category,
            severity,
            block,
            inode: None,
            detail: format!("{fault}; it is the top of the tree, so no inode of it is found"),
        });
    }

    /// Keep `anomaly` as one a caller's read went on past, where it is one a strict policy holds
    /// fatal. What is below that line is what every read goes past.
    fn keep(&mut self, anomaly: &Anomaly) {
        if !self.scanning && ReadPolicy::Strict.is_fatal(anomaly.severity) {
            self.passed.note(anomaly.to_finding(self.block_size()));
        }
    }

    /// How block zero stands to the live checkpoint, and each checkpoint opening passed over,
    /// each as the deviation it is: what a scan reports of them.
    pub(crate) fn checkpoint_anomalies(&self) -> Vec<Anomaly> {
        let live = self.xid();
        let block_zero = self.block_zero;
        let mut out = Vec::new();
        let mut at = |severity: Severity, block: u64, detail: String| {
            out.push(Anomaly {
                category: Category::Checkpoint,
                severity,
                block: Some(block),
                inode: None,
                detail,
            });
        };
        match block_zero {
            // What the checkpoint chosen is to the one macOS mounts is said of the checkpoint.
            BlockZero::Current | BlockZero::Later { .. } => {}
            BlockZero::Older { .. } => at(
                Severity::Cosmetic,
                0,
                format!(
                    "{}; {block_zero}, and the container is read at transaction {live}",
                    crate::finding::NOT_CLEANLY_UNMOUNTED
                ),
            ),
            _ => at(
                Severity::Integrity,
                0,
                format!(
                    "{block_zero}, and the container is read at the live checkpoint, \
                     transaction {live}"
                ),
            ),
        }
        out.extend(self.passed_over_anomalies().into_iter().map(|(_, a)| a));
        let chosen = self
            .not_loaded_error()
            .into_iter()
            .chain(self.chosen_error());
        out.extend(chosen.map(|err| Anomaly {
            category: Category::Checkpoint,
            severity: Severity::Integrity,
            block: Some(self.checkpoint_address),
            inode: None,
            detail: err.to_string(),
        }));
        out
    }

    /// Each checkpoint opening passed over, as the deviation it is.
    fn passed_over_anomalies(&self) -> Vec<(PassedOver, Anomaly)> {
        let live = self.xid();
        // A checkpoint block zero was written after is one a write finished, so one passed
        // over at or below block zero's transaction is damage rather than an interrupted write.
        let written = match self.block_zero {
            BlockZero::Newer { xid } | BlockZero::NotLoaded { xid } | BlockZero::Later { xid } => {
                xid
            }
            _ => live,
        };
        let judged = |passed: &PassedOver| {
            if passed.reason == SAME_TRANSACTION {
                let detail = format!(
                    "two whole checkpoints record transaction {}, so which one the container is \
                     at is not known; it is read at the one in the lower slot",
                    passed.xid
                );
                return (Severity::Integrity, detail);
            }
            let (severity, what) = if passed.reason == FOREIGN {
                // Every checkpoint passed over is newer than the live one, so a read taking the
                // newest whole checkpoint, as the reference's procedure does, reads the other
                // container.
                (
                    Severity::Integrity,
                    "a read taking the newest whole checkpoint reads that container",
                )
            } else if macos_passes_over(passed.reason) {
                // A finished write as much as an interrupted one: it is what the checkpoint
                // reaches, not where it stands to block zero, that macOS refuses.
                (Severity::Integrity, "macOS passes it over as well")
            } else if passed.xid <= written {
                (Severity::Integrity, "block zero records it as written")
            } else {
                (Severity::Cosmetic, crate::finding::NOT_CLEANLY_UNMOUNTED)
            };
            let detail = format!(
                "the checkpoint at transaction {} is not whole ({}) and {what}; the container is \
                 read at transaction {live}",
                passed.xid, passed.reason
            );
            (severity, detail)
        };
        self.passed_over
            .iter()
            .map(|passed| {
                let (severity, detail) = judged(passed);
                let anomaly = Anomaly {
                    category: Category::Checkpoint,
                    severity,
                    block: Some(passed.address),
                    inode: None,
                    detail,
                };
                (passed.clone(), anomaly)
            })
            .collect()
    }

    /// Hold the state the container is read at to being its newest. A checkpoint passed over for
    /// damage, or a second one of the live transaction, may be the state it was left in, so a
    /// strict open refuses the older one in its place and a lenient one keeps that it reads it.
    ///
    /// The checkpoint of a write that did not finish leaves the one before it the newest the
    /// container has, and another container's is no state of this one: both are a scan's to
    /// report.
    fn hold_passed_over(&mut self) -> Result<(), ReadError> {
        let live = self.xid();
        for (passed, anomaly) in self.passed_over_anomalies() {
            if passed.reason == FOREIGN {
                continue;
            }
            if self.policy.is_fatal(anomaly.severity) {
                return Err(ReadError::CheckpointPassedOver {
                    block: passed.address,
                    xid: passed.xid,
                    reason: passed.reason,
                    live,
                });
            }
            self.keep(&anomaly);
        }
        Ok(())
    }

    /// The caps this read is held to.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Fill `buf` from the container's bytes beginning at block `block`.
    ///
    /// A file's bytes carry nothing that identifies them, no header and no checksum, so this
    /// hands back what is at the address and says nothing about whether it is the right data.
    ///
    /// # Errors
    ///
    /// [`ReadError::OutOfRange`] where the run leaves the container, and
    /// [`ReadError::SourceEnds`] where the source does not reach that far.
    pub fn read_blocks(&mut self, block: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        self.read_within(block, 0, buf)
    }

    /// Fill `buf` from the container's bytes beginning `skip` bytes into block `block`, a
    /// number of bytes smaller than a block, every block the run meets inside the container.
    pub(crate) fn read_within(
        &mut self,
        block: u64,
        skip: u64,
        buf: &mut [u8],
    ) -> Result<(), ReadError> {
        let bs = u64::from(self.block_size());
        let blocks = (skip + buf.len() as u64).div_ceil(bs);
        if block
            .checked_add(blocks)
            .is_none_or(|end| end > self.superblock.block_count)
        {
            return Err(ReadError::OutOfRange { block });
        }
        let offset = offset_of(self.base, block, bs)
            .and_then(|at| at.checked_add(skip))
            .ok_or(ReadError::OutOfRange { block })?;
        crate::io::read_exact_into(&mut self.src, offset, buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                ReadError::SourceEnds { block }
            } else {
                ReadError::from(e)
            }
        })
    }

    /// The object at block `address`, verified and held against `expect`.
    pub(crate) fn read_object(
        &mut self,
        address: u64,
        expect: &Expect,
    ) -> Result<Object, ReadError> {
        self.object_as_read(address, expect)
            .map_err(|fault| self.refuse(object_in_words(expect.kinds), address, fault))
    }

    /// [`read_object`](Self::read_object), saying nothing of the listed ranges.
    fn object_as_read(&mut self, address: u64, expect: &Expect) -> Result<Object, ReadError> {
        self.looked_at = self.looked_at.wrapping_add(1);
        let object = match self.cache.get(address) {
            Some(held) => Arc::clone(held),
            None => {
                let mut bytes = vec![0u8; self.block_size() as usize];
                self.read_blocks(address, &mut bytes)?;
                if !verify(&bytes) {
                    return Err(ReadError::BadChecksum {
                        object: object_name(expect.kinds),
                        block: address,
                    });
                }
                let object = Arc::new(Block {
                    bytes: bytes.into(),
                    node: OnceLock::new(),
                });
                self.cache.insert(address, Arc::clone(&object));
                object
            }
        };
        let header = ObjectHeader::read_from(&object)?;
        let fault = if !expect.kinds.contains(&header.kind()) {
            Some("an object of another type")
        } else if expect
            .subtype
            .is_some_and(|subtype| header.subtype != u32::from(subtype))
        {
            Some("an object of another subtype")
        } else if header.storage() != expect.storage {
            Some("an object stored another way")
        } else if header.oid != expect.oid {
            Some("an object recording another identifier")
        } else if header.xid == 0
            || match expect.xid {
                Xid::AtMost(xid) => header.xid > xid,
                Xid::Exactly(xid) => header.xid != xid,
            }
        {
            // Zero is no transaction, and the format keeps it off the disk (reference p. 12).
            // One past the checkpoint read is of a later state: the address was written again,
            // which is what an earlier state meets where a later transaction reused a block.
            Some(if header.xid > self.xid() {
                WRITTEN_SINCE
            } else {
                "an object from another transaction"
            })
        } else if header.other_flags() != 0 {
            Some("an object carrying flags this crate does not read")
        } else {
            None
        };
        if let Some(fault) = fault {
            return Err(ReadError::WrongObject {
                block: address,
                fault,
            });
        }
        Ok(object)
    }

    /// The bytes of the block at `address`, as an object nothing has held to a node's rules.
    #[cfg(test)]
    pub(crate) fn unmarked(&mut self, address: u64) -> Object {
        let mut bytes = vec![0u8; self.block_size() as usize];
        self.read_blocks(address, &mut bytes).expect("a block");
        Arc::new(Block {
            bytes: bytes.into(),
            node: OnceLock::new(),
        })
    }

    /// The newest version of virtual object `oid` no later than transaction `xid`, in the object
    /// map whose mapping tree is `map`.
    ///
    /// An answer that passed every check is held, and answers the next read that asks the same.
    /// The object it leads to is read and verified each time.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingObject`] where the map holds no such version,
    /// [`ReadError::BadMapValue`] where the version it holds carries a flag other than its
    /// encryption generation, and [`ReadError::BadGeometry`] where it maps an object of another
    /// size than one block.
    pub(crate) fn resolve(
        &mut self,
        map: &TreeRoot,
        oid: u64,
        xid: u64,
    ) -> Result<(MapKey, MapValue), ReadError> {
        // Where a record lies in listed bytes is judged by every read that rests on it, so an
        // answer stands for a search only where there are none.
        let holds = !self.lists_bad_ranges();
        let (map_root, asked) = ((map.oid, map.max_xid), MapKey { oid, xid });
        if holds && let Some(held) = self.resolved.get(map_root, asked) {
            // An answer costs a budget counted in objects what the search for it did.
            self.looked_at = self.looked_at.wrapping_add(held.looked_at);
            return Ok(held.found);
        }
        let before = self.looked_at;
        let found = self.search_map(map, oid, xid)?;
        if holds {
            self.resolved.put(Resolved {
                map: map_root,
                asked,
                found,
                looked_at: self.looked_at.wrapping_sub(before),
            });
        }
        Ok(found)
    }

    /// The search [`resolve`](Self::resolve) answers from: down the mapping tree `map`, holding
    /// each node of it and the record found to every rule.
    fn search_map(
        &mut self,
        map: &TreeRoot,
        oid: u64,
        xid: u64,
    ) -> Result<(MapKey, MapValue), ReadError> {
        let target = MapKey { oid, xid };
        let found = btree::find_placed(self, map, &|key: &[u8]| {
            MapKey::read_from(key).map(|k| k.cmp(&target))
        })?;
        let Some((key, value, place)) = found else {
            return Err(ReadError::MissingObject { oid, xid });
        };
        let key = MapKey::read_from(&key)?;
        if key.oid != oid {
            self.hold_parts(OBJECT_MAP, place.block, &[place.key])?;
            return Err(ReadError::MissingObject { oid, xid });
        }
        let met = self.asked().record(place);
        let at = (Category::Tree, Some(place.block), None);
        self.hold_listed("a record of the object map", &met, at, |err| {
            format!("{err}, so records of the tree it leads to may be missing")
        })?;
        let value = MapValue::read_from(&value)?;
        // The generation names which configuration's keys an encrypted object takes; whether the
        // object is encrypted is a flag of its own, so the generation alone leaves the read as it
        // is (reference p. 48).
        if value.flags & !CRYPTO_GENERATION != 0 {
            return Err(ReadError::BadMapValue {
                oid,
                flags: value.flags,
            });
        }
        if value.size != self.block_size() {
            return Err(ReadError::BadGeometry {
                field: "a mapped object's size",
                value: u64::from(value.size),
                why: "an object of more than a block, which this crate does not read",
            });
        }
        Ok((key, value))
    }

    /// The virtual object `oid` at the newest version no later than `xid`, read and verified.
    pub(crate) fn read_virtual(
        &mut self,
        map: &TreeRoot,
        oid: u64,
        xid: u64,
        kinds: &'static [u16],
        subtype: Option<u16>,
    ) -> Result<(u64, Object), ReadError> {
        let found = self.resolve(map, oid, xid)?;
        self.read_resolved(found, kinds, subtype)
    }

    /// The object of the version [`resolve`](Self::resolve) found, read and verified, and the
    /// address it is at.
    pub(crate) fn read_resolved(
        &mut self,
        (key, value): (MapKey, MapValue),
        kinds: &'static [u16],
        subtype: Option<u16>,
    ) -> Result<(u64, Object), ReadError> {
        let object = self.read_object(
            value.address,
            &Expect {
                kinds,
                subtype,
                storage: Storage::Virtual,
                oid: key.oid,
                xid: Xid::Exactly(key.xid),
            },
        )?;
        Ok((value.address, object))
    }

    /// The mapping tree of the object map at physical address `address`, written no later
    /// than `xid`, and the map's header.
    pub(crate) fn object_map_at(
        &mut self,
        address: u64,
        xid: u64,
    ) -> Result<(ObjectMap, TreeRoot), ReadError> {
        let object = self.read_object(
            address,
            &Expect {
                kinds: &[kind::OBJECT_MAP],
                subtype: None,
                storage: Storage::Physical,
                oid: address,
                xid: Xid::AtMost(xid),
            },
        )?;
        self.hold_object(OBJECT_MAP, Category::Tree, address, ObjectMap::SIZE)?;
        let map = ObjectMap::read_from(&object)?;
        let tree = TreeRoot::object_map(map.tree_oid, map.header.xid);
        Ok((map, tree))
    }

    /// The live checkpoint's mappings of its ephemeral objects: those of every mapping block
    /// before its superblock in the ring, in order.
    pub(crate) fn checkpoint_mappings(&mut self) -> Result<Arc<[CheckpointMapping]>, ReadError> {
        if let Some(held) = &self.ephemeral {
            return Ok(Arc::clone(held));
        }
        let mappings: Vec<CheckpointMapping> = self
            .checkpoint_maps()?
            .into_iter()
            .flat_map(|(_, _, mappings)| mappings)
            .collect();
        let held: Arc<[CheckpointMapping]> = mappings.into();
        self.ephemeral = Some(Arc::clone(&held));
        Ok(held)
    }

    /// Each mapping block of the live checkpoint, before its superblock in the ring, in order:
    /// its address, its header, and its mappings. The checkpoint's blocks begin at the
    /// superblock's descriptor index and number its descriptor length, the superblock among
    /// them (reference p. 31). Opening held each of those blocks to the checkpoint's
    /// transaction, so only their contents are read here.
    pub(crate) fn checkpoint_maps(
        &mut self,
    ) -> Result<Vec<(u64, CheckpointMap, Vec<CheckpointMapping>)>, ReadError> {
        let areas = self.superblock.checkpoint;
        let ring = u64::from(self.superblock.desc_area_blocks());
        let mut maps = Vec::new();
        let mut block = vec![0u8; self.block_size() as usize];
        for k in 0..u64::from(areas.desc_len.saturating_sub(1)) {
            let address = areas.desc_base + (u64::from(areas.desc_index) + k) % ring;
            self.read_blocks(address, &mut block)?;
            let (map, mappings) = CheckpointMap::read_from(&block)?;
            maps.push((address, map, mappings));
        }
        Ok(maps)
    }

    /// The block the live checkpoint keeps ephemeral object `oid` at.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingObject`] where no mapping of the live checkpoint names it, and
    /// [`ReadError::WrongObject`] where two do: an identifier names one object.
    pub(crate) fn ephemeral_address(&mut self, oid: u64) -> Result<u64, ReadError> {
        let xid = self.xid();
        let index = match &self.ephemeral_by_oid {
            Some(index) => Arc::clone(index),
            None => {
                let mut index: Vec<(u64, u64)> = self
                    .checkpoint_mappings()?
                    .iter()
                    .map(|mapping| (mapping.oid, mapping.address))
                    .collect();
                index.sort_unstable();
                let index: Arc<[(u64, u64)]> = index.into();
                self.ephemeral_by_oid = Some(Arc::clone(&index));
                index
            }
        };
        let at = index.partition_point(|&(named, _)| named < oid);
        let mut naming = index[at..].iter().take_while(|&&(named, _)| named == oid);
        let &(_, first) = naming.next().ok_or(ReadError::MissingObject { oid, xid })?;
        if let Some(&(_, second)) = naming.next() {
            return Err(ReadError::WrongObject {
                block: second,
                fault: "an identifier another mapping of the checkpoint names",
            });
        }
        Ok(first)
    }

    /// The live checkpoint's space manager: the container's own account of which of its blocks
    /// are allocated.
    ///
    /// # Errors
    ///
    /// [`ReadError::MissingObject`] where no mapping of the live checkpoint names it, and
    /// whatever reading and verifying it refuses.
    pub(crate) fn space_manager(&mut self) -> Result<SpaceManager, ReadError> {
        let xid = self.xid();
        let oid = self.superblock.space_manager_oid;
        let mappings = self.checkpoint_mappings()?;
        let mapping = mappings
            .iter()
            .find(|mapping| mapping.oid == oid)
            .copied()
            .ok_or(ReadError::MissingObject { oid, xid })?;
        let (at, len) = (Category::Space, SpaceManager::SIZE);
        self.hold_object(MANAGER, at, mapping.address, len)?;
        let object = self.read_ephemeral(&mapping, kind::SPACE_MANAGER, xid)?;
        Ok(SpaceManager::read_from(&object)?)
    }

    /// The ephemeral object `mapping` names, read whole, verified, and held to being of `kind`
    /// and written no later than `live`.
    pub(crate) fn read_ephemeral(
        &mut self,
        mapping: &CheckpointMapping,
        kind: u16,
        live: u64,
    ) -> Result<Vec<u8>, ReadError> {
        let bs = u64::from(self.block_size());
        let size = u64::from(mapping.size);
        if size == 0 || size % bs != 0 || size > MAX_EPHEMERAL_BYTES {
            return Err(ReadError::BadGeometry {
                field: "an ephemeral object's size",
                value: size,
                why: "not whole blocks, or more than this crate reads",
            });
        }
        // The header is in the first block, and what it says is held to the mapping before the
        // rest is read: a mapping may claim sixteen mebibytes for an object that is not there.
        let mut bytes = vec![0u8; bs as usize];
        self.read_blocks(mapping.address, &mut bytes)?;
        let header = ObjectHeader::read_from(&bytes)?;
        if size > bs {
            if header.oid != mapping.oid || header.type_word != mapping.type_word {
                return Err(ReadError::WrongObject {
                    block: mapping.address,
                    fault: "an object of another type or identifier than its mapping says",
                });
            }
            bytes.resize(size as usize, 0);
            self.read_blocks(mapping.address + 1, &mut bytes[bs as usize..])?;
        }
        if !verify(&bytes) {
            return Err(ReadError::BadChecksum {
                object: "ephemeral object",
                block: mapping.address,
            });
        }
        // A mapping's type is the whole 32-bit type word, flags included (reference p. 40). A
        // subtype other than the mapping's is read past here, and graded by the scan.
        let fault = if header.kind() != kind || header.type_word != mapping.type_word {
            Some("an object of another type than its mapping says")
        } else if header.storage() != Storage::Ephemeral {
            Some("an object stored another way")
        } else if header.oid != mapping.oid {
            Some("an object recording another identifier")
        } else if header.xid == 0 || header.xid > live {
            Some("an object from another transaction")
        } else {
            None
        };
        match fault {
            Some(fault) => Err(ReadError::WrongObject {
                block: mapping.address,
                fault,
            }),
            None => Ok(bytes),
        }
    }

    /// Whether macOS loads the checkpoint `sb` ends, a whole one, as far as its space manager
    /// decides it: the space manager gives each free queue, the internal pool's and the main
    /// device's, the node limit a container of `sb`'s size is formatted with
    /// ([`QueueNodeLimits`]). `mapped` is each ring block's mappings of ephemeral objects.
    ///
    /// macOS 15, 26 and 27 load no checkpoint whose space manager gives either queue another
    /// limit, and mount the container at the checkpoint before it: every other limit tried was
    /// refused, from zero to 65,535, either side of the one given and of two mebibytes of nodes,
    /// at 4 and 64 KiB blocks, while `fsck_apfs` passed each. A container `diskutil` shrinks or
    /// grows is given the limits of its new size. A space manager this does not find, of
    /// another size than a container of `sb`'s size has, that does not read or verify, or that is
    /// more than `budget`, the bytes this open may still read, is not judged here.
    fn space_manager_loads(
        &mut self,
        sb: &ContainerSuperblock,
        mapped: &[Vec<CheckpointMapping>],
        budget: &mut u64,
    ) -> Result<(), &'static str> {
        let found = manager_of(sb, mapped);
        let bs = u64::from(sb.block_size);
        let size = ChunkGeometry::of(sb.block_count, sb.block_size)
            .manager_layout()
            .1
            .div_ceil(bs)
            .saturating_mul(bs);
        let Some(mapping) = found.filter(|mapping| u64::from(mapping.size) == size) else {
            return Ok(());
        };
        let Some(left) = budget.checked_sub(size) else {
            return Ok(());
        };
        *budget = left;
        let Some(sm) = self
            .read_ephemeral(&mapping, kind::SPACE_MANAGER, sb.header.xid)
            .ok()
            .and_then(|object| SpaceManager::read_from(&object).ok())
        else {
            return Ok(());
        };
        let given = QueueNodeLimits::of(sb.block_count, sb.block_size);
        let recorded = (
            sm.free_queues[SpaceManager::INTERNAL_POOL].tree_node_limit,
            sm.free_queues[SpaceManager::MAIN_QUEUE].tree_node_limit,
        );
        if recorded == (given.pool, given.main) {
            Ok(())
        } else {
            Err(QUEUE_LIMITS)
        }
    }

    /// Whether every object the checkpoint `sb` ends reaches verifies, a whole checkpoint: each
    /// ephemeral object its mapping blocks name, its object map, and the superblock of each
    /// volume it lists, with the map's nodes on the way to it. `mapped` is each ring block's
    /// mappings, and `budget` the bytes this open may still read; what is past it is taken as sound.
    ///
    /// macOS 15, 26 and 27 load no checkpoint one of these fails for, and mount the container at
    /// the newest one before it none fails for (observed). One byte was inverted in the space
    /// manager, the reaper, a free queue's root, the object map, the map's root or the volume
    /// superblock of the newest checkpoint, and in an object of the one before it as well, which
    /// macOS then passed over too. `fsck_apfs` reads the newest one where the free queue is what
    /// fails, and the kernel does not.
    ///
    /// Only a checksum is judged. An object recorded as another than the one asked for, one this
    /// crate does not read, and one the source does not give are for the read that needs it.
    pub(crate) fn reached_verifies(
        &mut self,
        sb: &ContainerSuperblock,
        mapped: &[Vec<CheckpointMapping>],
        budget: &mut u64,
    ) -> Result<(), Unverified> {
        let bs = u64::from(self.block_size());
        for mapping in mappings_of(sb, mapped) {
            if !self.ephemeral_verifies(mapping, budget) {
                return Err(Unverified {
                    reason: EPHEMERAL_DAMAGED,
                    block: mapping.address,
                    len: u64::from(mapping.size),
                });
            }
        }
        let damaged = |reason, block| Unverified {
            reason,
            block,
            len: bs,
        };
        let xid = sb.header.xid;
        if *budget < bs {
            return Ok(());
        }
        let found = self.charged(budget, |container| {
            container.object_map_at(sb.object_map_oid, xid)
        });
        let tree = match found {
            Ok((_, tree)) => tree,
            Err(ReadError::BadChecksum { block, .. }) => {
                return Err(damaged(OBJECT_MAP_DAMAGED, block));
            }
            Err(_) => return Ok(()),
        };
        for (_, oid) in sb.volumes() {
            if *budget < bs {
                return Ok(());
            }
            let found = match self.charged(budget, |container| container.resolve(&tree, oid, xid)) {
                Ok(found) => found,
                Err(ReadError::BadChecksum { block, .. }) => {
                    return Err(damaged(OBJECT_MAP_DAMAGED, block));
                }
                Err(_) => continue,
            };
            let volume = self.charged(budget, |container| {
                container.read_resolved(found, &[kind::VOLUME_SUPERBLOCK], None)
            });
            if let Err(ReadError::BadChecksum { block, .. }) = volume {
                return Err(damaged(VOLUME_DAMAGED, block));
            }
        }
        Ok(())
    }

    /// `read`, with a block taken from `budget` for each object it looks at, one the cache holds
    /// among them.
    fn charged<T>(&mut self, budget: &mut u64, read: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.looked_at;
        let out = read(self);
        let objects = self.looked_at.wrapping_sub(before);
        *budget = budget.saturating_sub(objects.saturating_mul(u64::from(self.block_size())));
        out
    }

    /// Whether the checksum of the ephemeral object `mapping` names covers it, reading no more
    /// than `budget` bytes and taking what it reads from it. An object the format gives no
    /// checksum, one of a size this crate does not read, one past the budget, and one the source
    /// does not give are taken as ones that verify.
    pub(crate) fn ephemeral_verifies(
        &mut self,
        mapping: &CheckpointMapping,
        budget: &mut u64,
    ) -> bool {
        let size = u64::from(mapping.size);
        let plain = ObjectHeader {
            checksum: 0,
            oid: mapping.oid,
            xid: 0,
            type_word: mapping.type_word,
            subtype: mapping.subtype,
        }
        .other_flags()
            == 0;
        if !plain
            || size == 0
            || size % u64::from(self.block_size()) != 0
            || size > MAX_EPHEMERAL_BYTES
            || size > *budget
        {
            return true;
        }
        *budget -= size;
        let mut bytes = vec![0u8; size as usize];
        self.read_blocks(mapping.address, &mut bytes).is_err() || verify(&bytes)
    }

    /// The container's own object map's mapping tree.
    pub(crate) fn container_map(&self) -> TreeRoot {
        TreeRoot::object_map(self.object_map.tree_oid, self.object_map.header.xid)
    }

    /// Steps 2 and 3 of opening: the descriptor area block zero names, held to the container
    /// and to [`MAX_DESCRIPTOR_BYTES`], and the newest whole checkpoint in it everything the
    /// checkpoint reaches verifies for, with the bytes of its superblock.
    ///
    /// Where each whole checkpoint reaches an object that does not verify, there is no earlier
    /// state to read, and the newest whole one is taken: what reads through it meets the damage,
    /// and a lenient read gets what the damage leaves.
    ///
    /// What the choice rests on is held to the listed ranges: every block of the area, since a
    /// newer superblock may have been in one that no longer reads as such, the space manager each
    /// checkpoint was judged by, and what a newer one was passed over for.
    fn find_checkpoint(&mut self, choice: CheckpointChoice) -> Result<Vec<u8>, ReadError> {
        let mut rests = Vec::new();
        let found = self.with_list_aside(|container, listed| {
            container.choose_checkpoint(choice, listed, &mut rests)
        });
        if self.lists_bad_ranges() && !matches!(found, Err(ReadError::Io { .. })) {
            for Rest {
                what,
                block,
                met,
                then,
            } in rests
            {
                let at = (Category::Checkpoint, Some(block), None);
                self.hold_listed(what, &met, at, |err| format!("{err}{then}"))?;
            }
        }
        found
    }

    /// [`find_checkpoint`](Self::find_checkpoint), adding to `rests` what the choice took from
    /// `listed`.
    fn choose_checkpoint(
        &mut self,
        choice: CheckpointChoice,
        listed: &Listed,
        rests: &mut Vec<Rest>,
    ) -> Result<Vec<u8>, ReadError> {
        let first = self.superblock.as_ref().clone();
        let area = &first.checkpoint;
        if (area.desc_blocks | area.data_blocks) & CHECKPOINT_AREA_IS_TREE != 0 {
            return Err(ReadError::UnsupportedCheckpoint);
        }
        let ring = u64::from(first.desc_area_blocks());
        let why = if ring == 0 {
            Some(UNDEFINED)
        } else if ring.saturating_mul(u64::from(first.block_size)) > MAX_DESCRIPTOR_BYTES {
            Some("more than the 16 MiB of descriptor area this crate reads")
        } else if area
            .desc_base
            .checked_add(ring)
            .is_none_or(|end| end > first.block_count)
        {
            Some("which runs past the container's last block")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(ReadError::BadGeometry {
                field: "the checkpoint descriptor area, in blocks,",
                value: ring,
                why,
            });
        }
        // One pass over the area: each block's type and transaction where its checksum covers
        // it, and whether it records the identity a checkpoint-mapping block is written with,
        // which is all wholeness asks of a mapping block, and of a mapping block its mappings,
        // which are all a candidate's ephemeral objects are found by, so no block is read twice.
        let bs = self.block_size() as usize;
        let mut slots: Vec<Option<Slot>> = Vec::with_capacity(ring as usize);
        let mut mapped: Vec<Vec<CheckpointMapping>> = Vec::with_capacity(ring as usize);
        let mut candidates = Vec::new();
        let mut bytes = vec![0u8; bs];
        for i in 0..ring {
            self.read_blocks(area.desc_base + i, &mut bytes)?;
            let header = verify(&bytes)
                .then(|| ObjectHeader::read_from(&bytes).ok())
                .flatten();
            slots.push(header.map(|h| Slot {
                kind: h.kind(),
                xid: h.xid,
                mapping: written_as(&h, Storage::Physical, area.desc_base + i),
            }));
            mapped.push(match header {
                Some(h) if h.kind() == kind::CHECKPOINT_MAP => CheckpointMap::read_from(&bytes)
                    .map(|(_, mappings)| mappings)
                    .unwrap_or_default(),
                _ => Vec::new(),
            });
            if header.is_some_and(|h| h.kind() == kind::CONTAINER_SUPERBLOCK)
                && let Ok(sb) = ContainerSuperblock::read_from(&bytes)
            {
                candidates.push((sb.header.xid, i, sb, bytes.clone()));
            }
        }
        candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.0));
        // What the area keeps, for a caller to choose from, and the ones of a transaction chosen.
        let mut held: Vec<KeptCheckpoint> = candidates
            .iter()
            .map(|(xid, index, sb, _)| KeptCheckpoint {
                address: area.desc_base + index,
                xid: *xid,
                broken: self.checkpoint_is_whole(sb, *index, &slots).err(),
                mounted: false,
            })
            .collect();
        let wanted: Vec<_> = match choice {
            CheckpointChoice::Transaction(xid) => {
                let of_it = candidates.iter().zip(&held);
                let whole = of_it.filter(|(found, at)| found.0 == xid && at.broken.is_none());
                whole.map(|(found, _)| found.clone()).collect()
            }
            _ => Vec::new(),
        };
        // The newest whole checkpoint that loads, the lower slot of two at one transaction, and
        // the other of those two recorded beside the ones passed over: which one the container
        // is at is not known. The newest whole one a damaged object keeps from loading is kept
        // beside why and how many were passed over before it, and is the live one where none
        // loads, or where the newest is asked for and no other of its transaction loads.
        let newest = choice == CheckpointChoice::Newest;
        let mut live: Option<(u64, u64, ContainerSuperblock, Vec<u8>)> = None;
        let mut damaged = None;
        let mut budget = MAX_JUDGED_BYTES;
        // What a newer checkpoint than the live one was passed over for.
        let mut lost = Vec::new();
        for (xid, index, sb, bytes) in candidates {
            if live.as_ref().is_some_and(|found| xid < found.0) {
                break;
            }
            let unloaded: Option<&Unloaded> = damaged.as_ref();
            if newest && unloaded.is_some_and(|found| xid < found.checkpoint.0) {
                break;
            }
            let whole = self.checkpoint_is_whole(&sb, index, &slots).and_then(|()| {
                let manager = manager_of(&sb, &mapped).filter(|_| !listed.is_empty());
                if let Some(CheckpointMapping { address, .. }) = manager {
                    let len = SpaceManager::SIZE as u64;
                    rests.push(Rest {
                        what: MANAGER,
                        block: address,
                        met: listed.within(self.place_of(address, 0), len).collect(),
                        then: String::new(),
                    });
                }
                self.space_manager_loads(&sb, &mapped, &mut budget)
            });
            let reason = match (whole, &live) {
                (Ok(()), Some(_)) => SAME_TRANSACTION,
                (Err(reason), None) => {
                    if newest && macos_passes_over(reason) {
                        damaged.get_or_insert(Unloaded {
                            reason,
                            before: self.passed_over.len(),
                            checkpoint: (xid, index, sb, bytes),
                        });
                    }
                    reason
                }
                (Err(_), Some(_)) => continue,
                (Ok(()), None) => match self.reached_verifies(&sb, &mapped, &mut budget) {
                    Ok(()) => {
                        live = Some((xid, index, sb, bytes));
                        continue;
                    }
                    Err(Unverified { reason, block, len }) => {
                        lost.push(Rest {
                            what: "an object of a checkpoint",
                            block,
                            met: listed.within(self.place_of(block, 0), len).collect(),
                            then: format!("{NEWER_MISSING}, that of transaction {xid}"),
                        });
                        damaged.get_or_insert(Unloaded {
                            reason,
                            before: self.passed_over.len(),
                            checkpoint: (xid, index, sb, bytes),
                        });
                        reason
                    }
                },
            };
            self.passed_over.push(PassedOver {
                address: area.desc_base + index,
                xid,
                reason,
            });
        }
        if live.is_none()
            && let Some(Unloaded {
                reason,
                before,
                checkpoint,
            }) = damaged
        {
            let twins: Vec<PassedOver> = self
                .passed_over
                .drain(before..)
                .skip(1)
                .filter(|p| p.xid == checkpoint.0 && macos_passes_over(p.reason))
                .map(|p| PassedOver {
                    reason: SAME_TRANSACTION,
                    ..p
                })
                .collect();
            self.passed_over.extend(twins);
            live = Some(checkpoint);
            self.not_loaded = newest.then_some(reason);
            // The newest is the one read, whatever it was passed over for.
            lost.clear();
        }
        if let Some(mounted) = &live {
            let at = area.desc_base + mounted.1;
            for checkpoint in &mut held {
                checkpoint.mounted = checkpoint.address == at;
            }
        }
        // A transaction chosen: the one macOS mounts where it is that one's, and otherwise the
        // whole checkpoint of it in the lowest slot, whatever a newer one was passed over for.
        if let (CheckpointChoice::Transaction(xid), Some(mounted)) = (choice, &live)
            && mounted.0 != xid
        {
            let mounted = mounted.0;
            let Some(chosen) = wanted.into_iter().next() else {
                let mut whole: Vec<u64> = held
                    .iter()
                    .filter(|checkpoint| checkpoint.broken.is_none())
                    .map(|checkpoint| checkpoint.xid)
                    .collect();
                whole.dedup();
                return Err(ReadError::NoSuchCheckpoint { xid, held: whole });
            };
            let at = area.desc_base + chosen.1;
            self.passed_over.retain(|passed| passed.address != at);
            self.chosen_over = Some(mounted);
            live = Some(chosen);
        }
        self.checkpoints = held;
        rests.append(&mut lost);
        // The live superblock is one record, and every other block of the area one that no newer
        // superblock was found in.
        let at = |block: u64| block.saturating_mul(bs as u64);
        let begins = at(area.desc_base);
        let ends = at(area.desc_base + ring);
        let own = live.as_ref().map(|(_, index, ..)| area.desc_base + index);
        if let Some(own) = own {
            rests.push(Rest {
                what: "the container superblock",
                block: own,
                met: listed
                    .within(at(own), ContainerSuperblock::SIZE as u64)
                    .collect(),
                then: String::new(),
            });
        }
        let (before, after) = own.map_or((ends, ends), |own| (at(own), at(own + 1)));
        let others: Vec<BadRange> = listed
            .within(begins, before - begins)
            .chain(listed.within(after, ends - after))
            .collect();
        if let Some(first) = others.first() {
            rests.push(Rest {
                what: "the checkpoint descriptor area",
                block: (first.offset - self.base) / bs as u64,
                met: others,
                then: NEWER_MISSING.to_string(),
            });
        }
        let (_, index, sb, bytes) = live.ok_or(ReadError::NoCheckpoint)?;
        self.checkpoint_address = area.desc_base + index;
        *self.superblock = sb;
        Ok(bytes)
    }

    /// Whether the checkpoint whose superblock sits at `index` of the ring is whole: it is the
    /// container's own, the last block of the checkpoint it describes, and every mapping block
    /// before it verifies at its transaction. `slots` is what each ring block holds, or [`None`]
    /// where its checksum does not cover it.
    ///
    /// Block zero names the container and where its ring is, so a checkpoint is held to block
    /// zero's identifier as well as to its geometry. A container written over an older one of
    /// the same geometry, by anything that writes only the blocks the newer one uses, leaves the
    /// older one's checkpoints in the slots the newer has not reached, whole and at later
    /// transactions; Apple's own formatters zero the ring first (observed on every way macOS 14,
    /// 15, 26 and 27 offer, the whole-disk and the partitioned alike). Block zero is held to under a lenient
    /// read too, where it does not verify, as its geometry is: it is what says where the ring
    /// is at all.
    fn checkpoint_is_whole(
        &self,
        sb: &ContainerSuperblock,
        index: u64,
        slots: &[Option<Slot>],
    ) -> Result<(), &'static str> {
        let ring = slots.len() as u64;
        let c = &sb.checkpoint;
        // The checkpoint's first block and its length, the superblock last (reference p. 31).
        let (start, len) = (u64::from(c.desc_index), u64::from(c.desc_len));
        // A container superblock is an ephemeral object with the one reserved identifier
        // (reference p. 13).
        if !written_as(&sb.header, Storage::Ephemeral, OID_NX_SUPERBLOCK) {
            return Err("it records another identity than a container superblock's");
        }
        if sb.uuid != self.superblock.uuid {
            return Err(FOREIGN);
        }
        // Block zero's descriptor area is one range, so the word is compared whole, its tree
        // bit with it.
        if sb.block_size != self.superblock.block_size
            || sb.checkpoint.desc_base != self.superblock.checkpoint.desc_base
            || sb.checkpoint.desc_blocks != self.superblock.checkpoint.desc_blocks
        {
            return Err("it describes another geometry than block zero");
        }
        if sb.checkpoint.data_blocks & CHECKPOINT_AREA_IS_TREE != 0 {
            return Err("its data area is described by a tree, which this crate does not read");
        }
        if len == 0 || len > ring || start >= ring || (start + len - 1) % ring != index {
            return Err("it is not the last block of the checkpoint it describes");
        }
        for k in 0..len - 1 {
            match slots[((start + k) % ring) as usize] {
                None => return Err("a checkpoint-mapping block of it does not verify"),
                Some(slot) if slot.kind != kind::CHECKPOINT_MAP || slot.xid != sb.header.xid => {
                    return Err("a checkpoint-mapping block of it is from another transaction");
                }
                Some(slot) if !slot.mapping => {
                    return Err(
                        "a checkpoint-mapping block of it records another identity than its own",
                    );
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Refuse the live superblock where it describes a container this crate does not read.
    ///
    /// A block count whose bytes no 64-bit length counts is one no source holds, and a strict
    /// read refuses it. A lenient read opens the container, and a scan reports it as it reports
    /// any container recording more blocks than its source holds.
    fn check_live(&mut self) -> Result<(), ReadError> {
        let sb = &self.superblock;
        let (count, incompatible) = (sb.block_count, sb.incompatible_features);
        if offset_of(0, count, u64::from(sb.block_size)).is_none() {
            self.pass(
                Severity::Structural,
                None,
                ReadError::BadGeometry {
                    field: "block count",
                    value: count,
                    why: "more bytes than any source holds",
                },
            )?;
        }
        let unknown = incompatible & !SUPPORTED_CONTAINER_INCOMPAT;
        if unknown != 0 {
            return Err(ReadError::UnsupportedFeatures {
                scope: "container",
                bits: unknown,
                names: container_incompat_names(unknown),
            });
        }
        if count == 0 {
            return Err(ReadError::BadGeometry {
                field: "block count",
                value: 0,
                why: UNDEFINED,
            });
        }
        // The second format version is the one macOS 10.13 and later implement (reference
        // p. 38), and every container macOS 15, 26 and 27 wrote records it. A container
        // recording none is read as one by a lenient read, which a scan reports.
        if incompatible & container_incompat::VERSION2 == 0 {
            self.pass(
                Severity::Conformance,
                None,
                ReadError::BadGeometry {
                    field: "the container's format version",
                    value: 0,
                    why: UNDEFINED,
                },
            )?;
        }
        Ok(())
    }

    /// Step 5's first half: the container's object map, read whole before any lookup through it
    /// is trusted.
    fn read_object_map(&mut self) -> Result<(), ReadError> {
        let (map, tree) = self.object_map_at(self.superblock.object_map_oid, self.xid())?;
        self.object_map = map;
        self.check_map(&tree)
    }

    /// Read the mapping tree `tree` whole, so that every lookup through it answers what the tree
    /// holds.
    ///
    /// A lookup checks the nodes it enters and the node after its answer, and steers by keys
    /// it checks no further, and an object map holds older versions of an object beside the
    /// newest: a map whose keys disagree with its nodes can answer with an older version of a
    /// node, verified and real, as the one asked for. A walk of every node holds every key to
    /// what it leads to. A strict read refuses a map the walk refuses. A lenient one reads
    /// through it, as far as each lookup gets, and keeps that it did; a node the source failed
    /// to give is for the lookup that needs it.
    pub(crate) fn check_map(&mut self, tree: &TreeRoot) -> Result<(), ReadError> {
        // Each record is held to the listed ranges by the lookup that takes it.
        match self.unasked(|container| btree::check_whole(container, tree)) {
            Ok(()) => Ok(()),
            Err(ReadError::Io { .. }) if self.policy == ReadPolicy::Lenient => Ok(()),
            Err(fault) => self.pass(classify(&fault).1, None, fault),
        }
    }

    /// Step 5's second half: each volume's superblock, through the container's object map. One
    /// that cannot be read is set aside with why, and the source failing fails the open.
    fn read_volumes(&mut self) -> Result<(), ReadError> {
        let slots: Vec<(usize, u64)> = self.superblock.volumes().collect();
        for (slot, oid) in slots {
            // The one that is read is held to the listed ranges by its reader, and the others
            // lead to nothing it hands back.
            match self.with_list_aside(|container, _| container.read_volume(slot, oid)) {
                Ok(entry) => self.volumes.push(entry),
                Err(ReadError::Io { kind, message }) => {
                    return Err(ReadError::Io { kind, message });
                }
                Err(error) => self.unreadable.push(UnreadableVolume { slot, oid, error }),
            }
        }
        Ok(())
    }

    /// Hold the superblock of `volume`, which every read of the volume rests on, and the record
    /// of the object map it was found by, to the listed ranges.
    pub(crate) fn hold_volume(&mut self, volume: &VolumeEntry) -> Result<(), ReadError> {
        if !self.asking() {
            return Ok(());
        }
        let (map, xid) = (self.container_map(), self.xid());
        self.resolve(&map, volume.oid, xid)?;
        let (at, len) = (Category::Volume, VolumeSuperblock::SIZE);
        self.hold_object(VOLUME, at, volume.address, len)
    }

    /// The superblock of the volume in slot `slot`, virtual object `oid`.
    fn read_volume(&mut self, slot: usize, oid: u64) -> Result<VolumeEntry, ReadError> {
        let map = self.container_map();
        let xid = self.xid();
        let (address, object) =
            self.read_virtual(&map, oid, xid, &[kind::VOLUME_SUPERBLOCK], None)?;
        let superblock = VolumeSuperblock::read_from(&object)?;
        if superblock.index as usize != slot {
            return Err(ReadError::WrongObject {
                block: address,
                fault: "a volume superblock recording another slot as its own",
            });
        }
        Ok(VolumeEntry {
            slot,
            oid,
            address,
            superblock,
        })
    }
}

/// The mapping of the space manager of the checkpoint `sb` ends, where a block of `mapped`, each
/// ring block's mappings, holds one.
fn manager_of(
    sb: &ContainerSuperblock,
    mapped: &[Vec<CheckpointMapping>],
) -> Option<CheckpointMapping> {
    mappings_of(sb, mapped)
        .find(|mapping| {
            mapping.kind() == kind::SPACE_MANAGER && mapping.oid == sb.space_manager_oid
        })
        .copied()
}

/// The mappings of the checkpoint `sb` ends, in order: those of each block before its superblock
/// in the ring, where `mapped` is each ring block's.
fn mappings_of<'a>(
    sb: &ContainerSuperblock,
    mapped: &'a [Vec<CheckpointMapping>],
) -> impl Iterator<Item = &'a CheckpointMapping> + use<'a> {
    let ring = mapped.len() as u64;
    let (start, len) = (
        u64::from(sb.checkpoint.desc_index),
        u64::from(sb.checkpoint.desc_len),
    );
    (0..len.saturating_sub(1)).flat_map(move |k| &mapped[((start + k) % ring) as usize])
}

/// The most transactions [`ReadError::NoSuchCheckpoint`] names: a crafted descriptor area holds
/// thousands of checkpoints.
const MAX_NAMED: usize = 8;

/// What [`ReadError::NoSuchCheckpoint`] says of the transactions a container keeps a whole
/// checkpoint of, newest first.
fn kept(held: &[u64]) -> String {
    let named: Vec<String> = held.iter().take(MAX_NAMED).map(u64::to_string).collect();
    let more = held.len().saturating_sub(MAX_NAMED);
    match named.as_slice() {
        [] => "; it keeps none".to_string(),
        [one] => format!("; it keeps one of transaction {one}"),
        _ if more != 0 => format!(
            "; it keeps those of transactions {} and {more} before them",
            named.join(", ")
        ),
        [most @ .., last] => format!(
            "; it keeps those of transactions {} and {last}",
            most.join(", ")
        ),
    }
}

/// A whole checkpoint macOS does not load.
struct Unloaded {
    /// Why it does not.
    reason: &'static str,
    /// How many checkpoints were passed over before it.
    before: usize,
    /// Its transaction, its slot in the ring, its superblock and that superblock's block.
    checkpoint: (u64, u64, ContainerSuperblock, Vec<u8>),
}

/// An object a checkpoint reaches whose checksum does not cover it.
pub(crate) struct Unverified {
    /// Which it is, as why the checkpoint is passed over.
    reason: &'static str,
    /// The block it begins in.
    block: u64,
    /// How many bytes it takes.
    len: u64,
}

/// What one block of the checkpoint descriptor area holds, where its checksum covers it.
#[derive(Clone, Copy)]
struct Slot {
    /// Its object type.
    kind: u16,
    /// The transaction it records.
    xid: u64,
    /// Whether it records the identity a checkpoint-mapping block is written with: physical,
    /// at its own address.
    mapping: bool,
}

/// The identifier of the container superblock, the one object a container reserves one for
/// (reference p. 13).
const OID_NX_SUPERBLOCK: u64 = 1;

/// Whether `header` records the identity of an object stored as `storage` with identifier `oid`,
/// with no subtype and no flag this crate does not read, as every checkpoint object macOS wrote
/// does.
fn written_as(header: &ObjectHeader, storage: Storage, oid: u64) -> bool {
    header.storage() == storage
        && header.oid == oid
        && header.subtype == 0
        && header.other_flags() == 0
}

/// An object map header with nothing in it, which a container holds until it has read its own.
const fn empty_map() -> ObjectMap {
    ObjectMap {
        header: ObjectHeader {
            checksum: 0,
            oid: 0,
            xid: 0,
            type_word: 0,
            subtype: 0,
        },
        flags: 0,
        snapshot_count: 0,
        tree_type: 0,
        snapshot_tree_type: 0,
        tree_oid: 0,
        snapshot_tree_oid: 0,
        most_recent_snapshot: 0,
        pending_revert_min: 0,
        pending_revert_max: 0,
    }
}

/// What an object of the first of these types is called in an error.
fn object_name(kinds: &[u16]) -> &'static str {
    match kinds.first().copied() {
        Some(kind::CONTAINER_SUPERBLOCK) => "container superblock",
        Some(kind::BTREE_ROOT | kind::BTREE_NODE) => "tree node",
        Some(kind::OBJECT_MAP) => "object map",
        Some(kind::VOLUME_SUPERBLOCK) => "volume superblock",
        Some(kind::SNAPSHOT_EXTENSION) => "snapshot extension",
        Some(kind::BOOT_DRIVER) => "boot driver description",
        _ => "object",
    }
}

/// What a finding calls an object map.
pub(crate) const OBJECT_MAP: &str = "the object map";

/// What a finding calls a volume's superblock.
const VOLUME: &str = "the volume superblock";

/// What a finding calls the space manager.
const MANAGER: &str = "the space manager";

/// What a finding calls an object of the first of these types.
fn object_in_words(kinds: &[u16]) -> &'static str {
    match kinds.first().copied() {
        Some(kind::BTREE_ROOT | kind::BTREE_NODE) => TREE_BLOCK,
        Some(kind::OBJECT_MAP) => OBJECT_MAP,
        Some(kind::VOLUME_SUPERBLOCK) => VOLUME,
        _ => "an object of the container",
    }
}

/// The names the reference gives the container incompatible bits in `bits`.
fn container_incompat_names(bits: u64) -> String {
    named_bits(
        bits,
        &[
            (container_incompat::VERSION1, "the first format version"),
            (container_incompat::VERSION2, "the second format version"),
            (container_incompat::FUSION, "Fusion"),
        ],
    )
}

/// The names the reference gives the volume incompatible bits in `bits`.
fn volume_incompat_names(bits: u64) -> String {
    named_bits(
        bits,
        &[
            (volume_incompat::CASE_INSENSITIVE, "case-insensitive names"),
            (volume_incompat::DATALESS_SNAPSHOTS, "dataless snapshots"),
            (volume_incompat::ENCRYPTION_ROLLED, "rolled encryption keys"),
            (
                volume_incompat::NORMALIZATION_INSENSITIVE,
                "normalization-insensitive names",
            ),
            (volume_incompat::INCOMPLETE_RESTORE, "an incomplete restore"),
            (volume_incompat::SEALED, "a sealed volume"),
        ],
    )
}

/// `bits` as a comma-separated list of the names in `table`, an unnamed bit as its value.
fn named_bits(bits: u64, table: &[(u64, &str)]) -> String {
    let mut out = Vec::new();
    let mut rest = bits;
    for (bit, name) in table {
        if bits & bit != 0 {
            out.push((*name).to_string());
            rest &= !bit;
        }
    }
    let mut bit = 1u64;
    while rest != 0 {
        if rest & bit != 0 {
            out.push(format!("{bit:#x}"));
            rest &= !bit;
        }
        bit = bit.wrapping_shl(1);
    }
    out.join(", ")
}

/// Whether an object map says a change of its volume's encryption is in progress (reference
/// p. 49).
pub(crate) const fn map_is_changing_encryption(map: &ObjectMap) -> bool {
    map.flags & MAP_CRYPTO_CHANGING != 0
}

/// Whether an object map records the transactions a revert in progress is undoing
/// (reference p. 46).
pub(crate) const fn map_is_reverting(map: &ObjectMap) -> bool {
    map.pending_revert_min != 0 || map.pending_revert_max != 0
}

/// A failure opening or reading an APFS container.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The source could not be read, for a reason other than ending.
    #[error("i/o error ({kind:?}): {message}")]
    #[non_exhaustive]
    Io {
        /// How the error classified itself.
        kind: std::io::ErrorKind,
        /// What it said.
        message: String,
    },
    /// The source ends before the container does: the blocks a read wanted, the first of them
    /// `block`, are not all in it, or, where a strict open refuses a source shorter than the
    /// container, `block` is the first block it does not hold whole. The container counts on
    /// blocks the source does not hold, so the image is short rather than the source failing.
    #[error("the source ends before the blocks read from block {block} do")]
    #[non_exhaustive]
    SourceEnds {
        /// The first block of the read.
        block: u64,
    },
    /// Block zero holds no container superblock.
    #[error("no APFS container superblock at block zero")]
    NotApfs,
    /// A structure was too short, unsigned, or unterminated.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// An object's checksum does not cover it.
    #[error("{object} at block {block}: the checksum does not cover it")]
    #[non_exhaustive]
    BadChecksum {
        /// What the object was read as.
        object: &'static str,
        /// The block it was read from.
        block: u64,
    },
    /// A value that shapes the container is one the format does not define, or one this crate
    /// does not read.
    #[error("{field} is {value}, {why}")]
    #[non_exhaustive]
    BadGeometry {
        /// What the value is.
        field: &'static str,
        /// The value.
        value: u64,
        /// Why it is refused.
        why: &'static str,
    },
    /// A checkpoint area, the descriptor area or the data area, is a tree of ranges rather than
    /// one range.
    #[error("a checkpoint area described by a tree, which this crate does not read")]
    UnsupportedCheckpoint,
    /// No container superblock in the descriptor area verifies with a whole checkpoint.
    #[error("no whole checkpoint in the checkpoint descriptor area")]
    NoCheckpoint,
    /// Block zero and the live checkpoint's superblock cannot both be right, which a strict
    /// open refuses: see [`BlockZero::disagrees`].
    #[error("{block_zero}; the live checkpoint is transaction {live}")]
    #[non_exhaustive]
    BlockZeroDisagrees {
        /// How block zero stands to the live superblock.
        block_zero: BlockZero,
        /// The live checkpoint's transaction.
        live: u64,
    },
    /// A checkpoint that may be the container's newest state was passed over, so what would be
    /// read is another one: an earlier state, or the other of two of one transaction.
    #[error(
        "the checkpoint at transaction {xid}, in block {block}, is passed over: {reason}; what \
         is left to read is the checkpoint at transaction {live}"
    )]
    #[non_exhaustive]
    CheckpointPassedOver {
        /// The block of its container superblock.
        block: u64,
        /// Its transaction.
        xid: u64,
        /// Why it was passed over.
        reason: &'static str,
        /// The transaction of the checkpoint a lenient read takes in its place.
        live: u64,
    },
    /// The checkpoint read is the newest whole one, asked for with
    /// [`CheckpointChoice::Newest`], and macOS does not load it.
    #[error(
        "the checkpoint at transaction {xid}, in block {block}, is the newest whole one, and \
         macOS does not load it: {reason}"
    )]
    #[non_exhaustive]
    CheckpointNotLoaded {
        /// The block of its container superblock.
        block: u64,
        /// Its transaction.
        xid: u64,
        /// Why macOS does not load it.
        reason: &'static str,
    },
    /// The checkpoint read is one chosen by its transaction with
    /// [`CheckpointChoice::Transaction`], and macOS mounts another.
    #[error(
        "the container is read at the checkpoint of transaction {xid}, in block {block}, which \
         was chosen, and macOS mounts the one of transaction {mounted}"
    )]
    #[non_exhaustive]
    CheckpointChosen {
        /// The block of its container superblock.
        block: u64,
        /// Its transaction.
        xid: u64,
        /// The transaction of the checkpoint macOS mounts.
        mounted: u64,
    },
    /// No whole checkpoint of the descriptor area records the transaction
    /// [`CheckpointChoice::Transaction`] chose.
    #[error("the container keeps no whole checkpoint of transaction {xid}{}", kept(.held))]
    #[non_exhaustive]
    NoSuchCheckpoint {
        /// The transaction asked for.
        xid: u64,
        /// The transactions it keeps a whole checkpoint of, newest first.
        held: Vec<u64>,
    },
    /// The container or a volume carries an incompatible feature this crate does not read.
    #[error("unsupported {scope} features: {names} ({bits:#x})")]
    #[non_exhaustive]
    UnsupportedFeatures {
        /// `"container"` or `"volume"`.
        scope: &'static str,
        /// The bits outside what this crate reads.
        bits: u64,
        /// Their names, where the format gives them.
        names: String,
    },
    /// A volume is encrypted.
    #[error("volume {slot} is encrypted")]
    #[non_exhaustive]
    Encrypted {
        /// The volume's slot.
        slot: usize,
    },
    /// A volume's encryption is being changed: its superblock names the state of a change in
    /// progress, or its object map flags one.
    #[error("volume {slot}'s encryption is being changed")]
    #[non_exhaustive]
    EncryptionChanging {
        /// The volume's slot.
        slot: usize,
    },
    /// A volume records a revert to an earlier state that has not been carried out. A mount
    /// carries it out first, deleting the volume's current state (Apple File System Reference,
    /// pp. 46 and 55), so the tree the volume names is a state macOS discards.
    #[error("volume {slot} has a revert pending, which discards the state it holds")]
    #[non_exhaustive]
    RevertPending {
        /// The volume's slot.
        slot: usize,
    },
    /// A volume's directory entries are keyed without a hash, which no image this crate is held
    /// to carries.
    #[error("volume {slot} keys its directory entries by name without a hash")]
    #[non_exhaustive]
    UnhashedNames {
        /// The volume's slot.
        slot: usize,
    },
    /// A block address leaves the container.
    #[error("block {block} is outside the container")]
    #[non_exhaustive]
    OutOfRange {
        /// The block.
        block: u64,
    },
    /// An object that verifies is not the object that was asked for.
    #[error("the object at block {block} is {fault}")]
    #[non_exhaustive]
    WrongObject {
        /// The block it was read from.
        block: u64,
        /// How it differs from what was asked for.
        fault: &'static str,
    },
    /// An object map holds no version of an object at or before a transaction.
    #[error("no version of object {oid} at or before transaction {xid}")]
    #[non_exhaustive]
    MissingObject {
        /// The virtual identifier.
        oid: u64,
        /// The transaction.
        xid: u64,
    },
    /// An object map's record for an object carries a flag this crate does not read an object
    /// under: deleted, saved, encrypted, or stored without a header.
    #[error("object {oid}'s map record carries flags {flags:#x}")]
    #[non_exhaustive]
    BadMapValue {
        /// The virtual identifier.
        oid: u64,
        /// The flags.
        flags: u32,
    },
    /// A tree node does not frame.
    #[error("the tree node at block {block}: {fault}")]
    #[non_exhaustive]
    BadNode {
        /// The block.
        block: u64,
        /// What does not fit.
        fault: NodeFault,
    },
    /// A tree's shape is not a tree's: a level that does not step down by one, keys out of
    /// order or not matching the entry that leads to them, a node reached twice.
    #[error("the tree node at block {block}: {fault}")]
    #[non_exhaustive]
    BadTree {
        /// The block.
        block: u64,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// A walk visited more records than the limit allows.
    #[error("a walk reached the limit of {limit} records")]
    #[non_exhaustive]
    TooManyEntries {
        /// The limit.
        limit: usize,
    },
    /// No volume answers to the selection.
    #[error("the container holds no volume {selector}")]
    #[non_exhaustive]
    NoSuchVolume {
        /// The selection, as given.
        selector: String,
    },
    /// More than one volume carries the name a selection gives, so the name identifies none of
    /// them. Which of the volumes was meant is the caller's to say, by slot or by identifier.
    #[error(
        "the volumes in slots {} are each named {}, so the name names none of them",
        .slots.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    AmbiguousVolume {
        /// The name, as given.
        name: Vec<u8>,
        /// The slots of the volumes that carry it, in order.
        slots: Vec<usize>,
    },
    /// The volume has no snapshot of that name.
    #[error("the volume holds no snapshot {}", crate::escape::printable(.name))]
    #[non_exhaustive]
    NoSuchSnapshot {
        /// The name, as given.
        name: Vec<u8>,
    },
    /// A record of the file-system tree does not parse.
    #[error("a record of object {id} (kind {kind}): {fault}")]
    #[non_exhaustive]
    BadRecord {
        /// The object the record belongs to.
        id: u64,
        /// The record's kind.
        kind: u8,
        /// What does not parse.
        fault: String,
    },
    /// The volume holds no inode of that number.
    #[error("the volume holds no inode {inode}")]
    #[non_exhaustive]
    MissingInode {
        /// The inode.
        inode: u64,
    },
    /// A path names nothing.
    #[error("no such path: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotFound {
        /// The path.
        path: Vec<u8>,
    },
    /// A path passes through something that is not a directory.
    #[error("not a directory: {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    NotADirectory {
        /// The path.
        path: Vec<u8>,
    },
    /// An inode is not a symbolic link.
    #[error("inode {inode} is not a symbolic link")]
    #[non_exhaustive]
    NotASymlink {
        /// The inode.
        inode: u64,
    },
    /// Resolving a path met more symbolic links than the budget allows.
    #[error("too many symbolic links resolving {}", crate::escape::printable(.path))]
    #[non_exhaustive]
    SymlinkLoop {
        /// The path.
        path: Vec<u8>,
    },
    /// A directory entry carries a name no directory can hold: empty, `.`, `..`, or holding a
    /// slash or a NUL.
    #[error("{} is not a name a directory can hold", crate::escape::printable(.name))]
    #[non_exhaustive]
    HostileName {
        /// The name.
        name: Vec<u8>,
    },
    /// A directory entry names a directory the tree already reaches by another name, or one
    /// of its own ancestors. An APFS directory has one name and one parent, so the volume
    /// contradicts itself. A walk never descends into such a directory twice; a strict read
    /// refuses the volume for it, and a lenient one passes the repeat over.
    #[error(
        "a directory entry names directory inode {inode}, which the tree reaches by another \
         name as well"
    )]
    #[non_exhaustive]
    RepeatedDirectory {
        /// The directory inode named twice.
        inode: u64,
    },
    /// A directory lists one name twice: two entries whose stored names the volume compares as
    /// one, spelled alike, or apart in case where the volume folds it, or in normalization. The
    /// directory disagrees with itself about what the name is. A strict read refuses the volume
    /// for it. A lenient one takes the entry a lookup by the name finds, which is the first
    /// under the name's own hash, and passes the other over.
    #[error(
        "directory inode {directory} lists the name {} twice{}",
        crate::escape::printable(.name),
        as_the_other(.name, .other)
    )]
    #[non_exhaustive]
    RepeatedName {
        /// The directory listing the name.
        directory: u64,
        /// The name as the entry passed over stores it.
        name: Vec<u8>,
        /// The name as the entry a lookup finds stores it.
        other: Vec<u8>,
    },
    /// A name an inode records of itself is not one a tree of the files no path reaches can
    /// give it: a name no directory can hold, one another inode records in the same directory,
    /// a second name of a directory, a directory that is another kind of file, or a place below
    /// the inode itself. Nothing else answers for such a name where the directory's own record
    /// of it does not read. A strict read refuses it. A lenient one goes on without the name.
    #[error(
        "inode {inode} records the name {} in directory inode {directory}, {fault}",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    OwnName {
        /// The inode.
        inode: u64,
        /// The directory it records.
        directory: u64,
        /// The name it records there.
        name: Vec<u8>,
        /// Why the name is not used.
        fault: &'static str,
    },
    /// A directory entry names a directory from a directory other than the one it records as
    /// its parent. An APFS directory has one name, in its parent, so the volume contradicts
    /// itself, and the directory's subtree would be read where it does not belong. A strict
    /// read refuses it where a walk or a lookup meets it, and a lenient one reads through it.
    #[error(
        "directory inode {inode} is named in directory inode {named_in} and records inode \
         {parent} as its parent"
    )]
    #[non_exhaustive]
    MisplacedDirectory {
        /// The directory inode.
        inode: u64,
        /// The directory whose entry names it.
        named_in: u64,
        /// The parent it records.
        parent: u64,
    },
    /// A file's content is compressed with a method this build does not decode.
    #[error(
        "inode {inode} is compressed with decmpfs type {method}, which this build does not \
         decode{}",
        crate::compress::CompiledBy(
            crate::apfs::decmpfs::layout(*.method).and_then(|(_, encoding)| encoding.algorithm())
        )
    )]
    #[non_exhaustive]
    UnsupportedCompression {
        /// The inode.
        inode: u64,
        /// The compression type its header records.
        method: u32,
    },
    /// A compressed file's data holds a part of its encoding that this build's decoder does not
    /// read, in a type it otherwise decodes: an LZFSE stream's `bvx1` block.
    #[error("inode {inode}'s compressed data: chunk {chunk}: {fault}")]
    #[non_exhaustive]
    UnsupportedChunk {
        /// The inode.
        inode: u64,
        /// The chunk of the content the data decodes to.
        chunk: u64,
        /// What the decoder does not read.
        fault: String,
    },
    /// A compressed file's header or data does not decode as its type describes.
    #[error("inode {inode}'s compressed data: {fault}")]
    #[non_exhaustive]
    BadCompressed {
        /// The inode.
        inode: u64,
        /// What does not decode.
        fault: String,
    },
    /// A file extent does not describe a run of the container.
    #[error("the extent at byte {logical} of stream {stream}: {fault}")]
    #[non_exhaustive]
    BadExtent {
        /// The data stream.
        stream: u64,
        /// The extent's logical offset.
        logical: u64,
        /// The leaf of the file-system tree holding the extent record at fault, where the fault
        /// is one record's.
        block: Option<u64>,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// A file is larger than the read is allowed to hand out.
    #[error("inode {inode} is {size} bytes, more than the {limit}-byte cap this read is held to")]
    #[non_exhaustive]
    FileTooLarge {
        /// The inode.
        inode: u64,
        /// Its size.
        size: u64,
        /// The cap.
        limit: u64,
    },
    /// An attribute is larger than the read is allowed to hand out. One whose stream is longer
    /// than the container is a record the image gets wrong, and is [`ReadError::BadRecord`]:
    /// every byte of an attribute's stream is in a block of the container, each block at most
    /// once.
    #[error(
        "attribute {} of inode {inode} is {size} bytes, more than the {limit}-byte cap this read \
         is held to",
        crate::escape::printable(name)
    )]
    #[non_exhaustive]
    AttributeTooLarge {
        /// The inode it belongs to.
        inode: u64,
        /// Its name, as the bytes are stored.
        name: Vec<u8>,
        /// Its size.
        size: u64,
        /// The cap: [`Limits::max_file_bytes`](crate::Limits::max_file_bytes), or the most bytes
        /// this platform addresses in memory where that is smaller.
        limit: u64,
    },
    /// A walk of the volume reached more names than the limit allows.
    #[error("a walk of this volume reached the limit of {limit} names")]
    #[non_exhaustive]
    WalkTooLarge {
        /// The limit.
        limit: usize,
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
        /// The path, as far as it was built.
        path: Vec<u8>,
    },
    /// Bytes the read was to hand back lie in one of the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with. The list says so and not the
    /// filesystem, so the shared surface reports it as
    /// [`TreeError::BadRange`](crate::TreeError::BadRange). Only a strict read refuses them.
    #[error(transparent)]
    BadRange(#[from] crate::BadRangeRead),
}

/// How a name listed twice is spelled the other time, where the spellings differ.
fn as_the_other(name: &[u8], other: &[u8]) -> String {
    if name == other {
        String::new()
    } else {
        format!(", the other time as {}", crate::escape::printable(other))
    }
}

io_error!(ReadError);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apfs::forge::{BLOCK, Forge};

    #[test]
    fn a_held_answer_of_an_object_map_costs_and_refuses_what_a_search_does() {
        let mut container = Container::open(Forge::populated().cursor()).expect("opens");
        let (map, xid) = (container.container_map(), container.xid());
        let oid = container.volumes()[0].superblock.header.oid;
        container.resolved = ResolvedAnswers::default();
        let mut cost = || {
            let before = container.looked_at;
            let found = container
                .resolve(&map, oid, xid)
                .expect("the volume is mapped");
            (found, container.looked_at - before)
        };
        // The same answer, and the same charge to a budget counted in objects looked at.
        let searched = cost();
        assert!(searched.1 > 0, "a search looks at the map's nodes");
        assert_eq!(cost(), searched);
        // An object that is mapped and is not what is asked for is refused behind a held answer
        // as behind a search, and one the map does not hold is refused each time.
        for _ in 0..2 {
            let wrong = container.read_virtual(&map, oid, xid, &[kind::OBJECT_MAP], None);
            assert!(matches!(wrong, Err(ReadError::WrongObject { .. })));
            let missing = container.resolve(&map, 0x7777, xid);
            assert!(
                matches!(missing, Err(ReadError::MissingObject { .. })),
                "{missing:?}"
            );
        }
        // Asked for as of a transaction before the object's own, it is no answer.
        let written = searched.0.0.xid;
        let earlier = container.resolve(&map, oid, written - 1);
        assert!(
            matches!(earlier, Err(ReadError::MissingObject { .. })),
            "{earlier:?}"
        );
        // Another identifier that takes the same place is answered for itself, and this one again.
        let beside = container.resolve(&map, oid + RESOLVED as u64, xid);
        assert!(
            matches!(beside, Err(ReadError::MissingObject { .. })),
            "{beside:?}"
        );
        assert_eq!(container.resolve(&map, oid, xid).ok(), Some(searched.0));
    }

    #[test]
    fn a_record_of_an_object_map_in_listed_bytes_is_named_by_every_read_that_rests_on_it() {
        let forge = Forge::populated();
        let mut container = Container::open(forge.cursor()).expect("opens");
        let (map, xid) = (container.container_map(), container.xid());
        let oid = container.volumes()[0].superblock.header.oid;
        let target = MapKey { oid, xid };
        let (_, _, place) = btree::find_placed(&mut container, &map, &|key: &[u8]| {
            MapKey::read_from(key).map(|k| k.cmp(&target))
        })
        .expect("reads")
        .expect("the volume is mapped");
        let at = place.block * BLOCK as u64 + place.value.0 as u64;
        let list = format!("{at} 4 unreadable");
        let bad = crate::BadRanges::parse(list.as_bytes()).expect("a list");
        let options = OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .bad_ranges(bad);
        let mut container =
            Container::open_at(forge.cursor(), &options, CheckpointChoice::default())
                .expect("a lenient read goes on");
        // An answer found with the list put aside says nothing of where its record lies.
        container
            .with_list_aside(|container, _| container.resolve(&map, oid, xid))
            .expect("resolves");
        for _ in 0..3 {
            let met = container.passed.met();
            container
                .resolve(&map, oid, xid)
                .expect("a lenient read goes on");
            assert_eq!(container.passed.met(), met + 1);
        }
        container.policy = ReadPolicy::Strict;
        for _ in 0..2 {
            let refused = container.resolve(&map, oid, xid);
            assert!(
                matches!(refused, Err(ReadError::BadRange { .. })),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_refused_compression_names_the_feature_that_decodes_it() {
        // Type 11 keeps LZFSE inline: refused only by a build that left the decoder out.
        let refused = ReadError::UnsupportedCompression {
            inode: 18,
            method: 11,
        };
        assert_eq!(
            refused.to_string(),
            "inode 18 is compressed with decmpfs type 11, which this build does not decode; the \
             `lzfse` feature compiles its decoder"
        );
        // A type no decoder reads has no feature to name.
        let undefined = ReadError::UnsupportedCompression {
            inode: 18,
            method: 0x7f,
        };
        assert_eq!(
            undefined.to_string(),
            "inode 18 is compressed with decmpfs type 127, which this build does not decode"
        );
    }

    #[test]
    fn unnamed_bits_are_named_by_their_value() {
        assert_eq!(
            container_incompat_names(container_incompat::FUSION | 0x40),
            "Fusion, 0x40"
        );
        assert_eq!(
            volume_incompat_names(volume_incompat::SEALED),
            "a sealed volume"
        );
    }

    #[test]
    fn a_source_too_short_for_a_superblock_is_not_a_container() {
        let err = Container::open(std::io::Cursor::new(vec![0u8; 100]));
        assert!(matches!(err, Err(ReadError::NotApfs)));
    }

    #[test]
    fn zeros_are_not_a_container() {
        let err = Container::open(std::io::Cursor::new(vec![0u8; 8192]));
        assert!(matches!(err, Err(ReadError::NotApfs)));
    }
}
