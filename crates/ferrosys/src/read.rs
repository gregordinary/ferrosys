//! The reader: parse an ext4 filesystem back into inodes, directories, and file
//! contents.
//!
//! It reads filesystems other tools wrote, not only the ones this crate writes. Both
//! block mappings are followed to any depth — the extent tree, and the direct/indirect
//! map ext2 and ext3 use for every file; any inode size is honored, down to the 128-byte
//! inode that has no extended area at all; and every checksum is verified against the
//! object's own bytes, so a field an image carries and this crate does not model does not
//! read as corruption. A journal left needing recovery is replayed in memory as the
//! filesystem opens ([`Reader::journal_replay`]), and descriptors split into meta-groups by
//! `meta_bg` are found where each meta-group keeps them. [`Reader::lookup`] resolves a path
//! against the image's own root, following symbolic links as it goes and descending each
//! directory's hash index where it has one.
//!
//! # Robustness and strictness
//!
//! Two properties are kept apart. *Robustness* is always on: every on-disk field is
//! bounds-checked and every fallible step returns a [`ReadError`] rather than panicking
//! or reading out of range, on any input — including one built to break it.
//!
//! *Conformance strictness* is a policy: a threshold over the [`Severity`] of the
//! [`Anomaly`] a deviation carries. [`ReadPolicy::Strict`], the default, is fatal at any
//! anomaly a conformant ext4 would not carry, so a strict read either yields the
//! filesystem the image describes or names the deviation that stopped it.
//!
//! [`ReadPolicy::Lenient`] moves that threshold above every severity, so nothing is
//! fatal. A whole-image [`scan`](Reader::scan) walks the superblock, every group
//! descriptor, every in-use inode and its extent tree, and each indexed directory's names
//! against its hash index, with the journal and the state the last driver left the
//! filesystem in. It collects each deviation as an [`Anomaly`] into a [`ScanReport`]
//! instead of stopping at the first — the forensic counterpart to a strict read. The report projects to JSON, SARIF, or a
//! human table, and [`ScanReport::has_fatal`] applies a policy's threshold back to what
//! the scan found.
//!
//! The handle opens over any [`Read`] + [`Seek`] source at an arbitrary byte offset,
//! so it reads a filesystem embedded in a larger device or partition image as
//! readily as a bare one. That embedding is why the filesystem's own block count bounds
//! every reference before it is followed, separately from the source's length: the bytes
//! after the final block belong to whatever the image sits in, and a reference reaching
//! them is out of range however much source there is behind it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::rc::Rc;

use crate::acl::Acl;
use crate::alloc::{first_clear, set_bits, used_in_prefix};
use crate::bad_ranges::Listed;
use crate::csum::{Checksummer, Crc32c};
use crate::extent::{ExtentNode, node_capacity, parse_node, tail_offset};
use crate::feature::{Compat, FeatureSet, Incompat, LARGE_FILE_MIN_SIZE, Profile, RoCompat};
use crate::fidelity::Synthesis;
use crate::finding::{Family, Finding, Findings, PassedDeviations, Severity};
use crate::geometry::carries_superblock;
use crate::hash::HashSignedness;
use crate::io::{Bounded, offset_of, read_exact_at};
use crate::materialize::RESIZE_INO;
use crate::model::{MAX_LINKS, ROOT_INO};
#[cfg(test)]
use crate::ondisk::parse_inline;
use crate::ondisk::{
    BG_BLOCK_UNINIT, BG_INODE_UNINIT, BG_INODE_ZEROED, DIR_TAIL_LEN, DX_CHECKSUM_OFFSET,
    DX_ENTRY_LEN, DX_HASH_CONTINUED, DX_MAX_INDIRECT_LEVELS, DX_NODE_COUNT_OFFSET,
    DX_ROOT_COUNT_OFFSET, DX_TAIL_LEN, DirEntry, DxEntry, EXTENT_ENTRY_SIZE, EXTENT_TAIL_LEN,
    FileType, GOOD_OLD_FIRST_INODE, GOOD_OLD_INODE_SIZE, GroupDescriptor, Inode, InodeFlags,
    MMP_MAGIC, MMP_SEQ_CLEAN, MMP_SEQ_FSCK, MMP_SEQ_MAX, Mmp, ParseError, STATE_CLEAN,
    STATE_ERRORS, SuperBlock, XATTR_CHECKSUM_OFFSET, decode_device, dx_limit, dx_tail_offset,
    get_u16, get_u32, orphan_entries_len, parse_block_stored, parse_inline_stored, put_u16,
    read_dx_entries, read_dx_root_info, read_orphan_tail, superblock_checksum,
};
use crate::ondisk::{StoredXattr, XattrValue};
use crate::path::is_hostile_entry;
// The per-object checksum recipes, aliased because the local binding for a checksummer
// is itself called `csum`: `recipe::inode(csum, ..)` reads as what it is.
use crate::csum as recipe;
use crate::part::TreePart;
use crate::policy::{Limits, ReadPolicy};
use crate::source::Metadata;
use crate::tree::{Attributes, Bound, Child, FsTree, NodeKind, TreeEntry, TreeError, Usage};
use crate::xattr::Xattr;

mod copies;
mod lost_names;
pub use copies::{CopiedFilesystem, SuperblockCopies, superblock_copies};
use lost_names::Claims;
pub use lost_names::{LostBlock, LostName, LostNames};
mod unreached;
pub use unreached::{Unreached, UnreachedNode, UnreachedTop};

/// The `incompat` features whose on-disk layout this reader interprets: typed directory
/// entries, extent trees, 64-bit geometry, flex block groups, a superblock-stored checksum
/// seed, descriptors split into meta-groups, a journal needing recovery, encrypted inodes,
/// attribute values kept in inodes of their own, three-level directory indexes, content kept
/// inline in the inode, case-folded directories, and multiple-mount protection. Each of the
/// first five is a format this crate also writes. A set `incompat` bit outside this mask means
/// the reader cannot be certain it reads the image correctly. The
/// `incompat` word is the one an implementation must refuse when it does not recognize a
/// bit, so this mask is what a strict read enforces and a scan reports against.
const SUPPORTED_INCOMPAT: u32 = Incompat::FILETYPE.bits()
    | Incompat::EXTENTS.bits()
    | Incompat::SIXTY_FOUR_BIT.bits()
    | Incompat::FLEX_BG.bits()
    | Incompat::CSUM_SEED.bits()
    | Incompat::META_BG.bits()
    | INCOMPAT_RECOVER
    | INCOMPAT_ENCRYPT
    | INCOMPAT_EA_INODE
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA
    | INCOMPAT_CASEFOLD
    | INCOMPAT_MMP;

/// The byte the first superblock is at, whatever the block size.
const FIRST_SUPERBLOCK: u64 = 1024;

/// `mmp`: a host with the filesystem open keeps a block current to say so. The reader opens
/// nothing on anyone's behalf, so it follows the feature by reading the block and reporting
/// what it records. A raw bit, as the ones above are.
pub(crate) const INCOMPAT_MMP: u32 = 0x0000_0100;

/// `needs_recovery`: the journal holds committed transactions that have not reached their
/// home blocks. The reader follows it by replaying the log into an overlay when it opens the
/// filesystem, which writes nothing.
///
/// A raw bit rather than an [`Incompat`] flag, because [`Incompat`] is also what a formatter
/// may be asked for, and no formatter writes a filesystem that needs recovery.
pub(crate) const INCOMPAT_RECOVER: u32 = 0x0000_0004;

/// `encrypt`: some inodes may be encrypted. The reader follows it by reading everything that
/// is not ciphertext and refusing, inode by inode, what is: an encrypted file's data, an
/// encrypted directory's names, and an encrypted link's target are each
/// [`ReadError::Encrypted`]. Everything else on such a filesystem is stored as it is on any
/// other — inodes, extents, attributes, and the framing of every directory entry — so a scan
/// checks all of it.
///
/// A raw bit for the reason [`INCOMPAT_RECOVER`] is one: no formatter here writes it.
pub(crate) const INCOMPAT_ENCRYPT: u32 = 0x0001_0000;

/// `ea_inode`: an attribute's value may be kept in the data of an inode of its own, which the
/// attribute's entry names. The reader follows it by reading the value from that inode, held
/// to carrying the flag that says it holds one. A raw bit, as the two above are.
pub(crate) const INCOMPAT_EA_INODE: u32 = 0x0000_0400;

/// The longest value an attribute holds, in bytes: 64 KiB, the limit `xattr(7)` documents for
/// a Linux attribute value. Observed: the largest value a Linux 7.1 driver kept in an inode of
/// its own is exactly this long. A value kept in an inode is held to it before a byte of that
/// inode is read, which is what bounds the read: the length is the entry's own claim, and a
/// sparse inode holds any length while costing the image nothing.
const MAX_XATTR_VALUE: u32 = 65_536;

/// `stable_inodes`: the filesystem's UUID and its inode numbers do not change. Compatible, so
/// nothing that reads the filesystem has to know it. A raw bit, as the ones above are.
pub(crate) const COMPAT_STABLE_INODES: u32 = 0x0000_0800;

/// `uninit_bg` (`gdt_csum`): a group descriptor's flags may mark its inode table and bitmaps
/// uninitialized, and a crc16 protects each descriptor. `metadata_csum` supersedes it with the
/// same flags and a crc32c. A raw bit, as the ones above are.
pub(crate) const RO_COMPAT_GDT_CSUM: u32 = 0x0000_0010;

/// `bigalloc`: blocks are allocated in clusters of `2^(s_log_cluster_size - s_log_block_size)`
/// blocks, and the block bitmap indexes clusters. A raw bit, as the ones above are.
pub(crate) const RO_COMPAT_BIGALLOC: u32 = 0x0000_0200;

/// How many blocks one bit of a block bitmap stands for in the filesystem `sb` describes: a
/// cluster's under `bigalloc`, and one otherwise.
fn blocks_per_cluster(sb: &SuperBlock) -> u64 {
    if sb.feature_ro_compat & RO_COMPAT_BIGALLOC == 0 {
        return 1;
    }
    1 << sb
        .log_cluster_size
        .saturating_sub(sb.log_block_size)
        .min(30)
}

/// `large_dir`: a directory index may have two interior levels below its root, where one is
/// the most without it. A raw bit, as the ones above are.
pub(crate) const INCOMPAT_LARGEDIR: u32 = 0x0000_4000;

/// `inline_data`: an inode may keep its content in its 60-byte block area and its
/// `system.data` attribute rather than in blocks. A raw bit, as the ones above are.
pub(crate) const INCOMPAT_INLINE_DATA: u32 = 0x0000_8000;

/// `casefold`: a directory may compare its names, and hash its index, with their case folded.
/// The reader follows it by matching a name exactly as it is stored, which a case-folded
/// directory holds one way, and by reading such a directory through its blocks rather than its
/// index: folding a name needs the Unicode tables the volume names, and the stored name is
/// what is matched. A raw bit, as the ones above are.
pub(crate) const INCOMPAT_CASEFOLD: u32 = 0x0002_0000;

/// The `incompat` bits set in `incompat` that this reader does not interpret: the word
/// with every [`SUPPORTED_INCOMPAT`] bit cleared. Zero means every feature the image
/// advertises is one the reader follows.
fn unsupported_incompat(incompat: Incompat) -> u32 {
    incompat.bits() & !SUPPORTED_INCOMPAT
}

/// The `incompat` features ext4 defines that [`Incompat`] does not model, paired with
/// the names `dumpe2fs` and `tune2fs` print for them, so a report can be read straight
/// against those tools' output.
///
/// Naming a bit here is diagnosis, not support. What the reader follows is
/// [`SUPPORTED_INCOMPAT`] and nothing else, which holds some of these, and what a caller may
/// ask a formatter for is what [`Incompat`] models and nothing else, which holds none of them.
/// It exists so that an image the reader turns away is turned away by name.
const UNMODELLED_INCOMPAT: &[(&str, u32)] = &[
    ("compression", 0x0000_0001),
    ("needs_recovery", 0x0000_0004),
    ("journal_dev", 0x0000_0008),
    ("mmp", 0x0000_0100),
    ("ea_inode", 0x0000_0400),
    ("dirdata", 0x0000_1000),
    ("large_dir", 0x0000_4000),
    ("inline_data", 0x0000_8000),
    ("encrypt", 0x0001_0000),
    ("casefold", 0x0002_0000),
];

/// The name `dumpe2fs` and `tune2fs` print for the `incompat` bit `bit`, whether or not
/// [`Incompat`] models it, or `None` when `bit` is not one bit ext4 defines.
///
/// [`Incompat`] names the bits a formatter may be asked for. ext4 defines more: features this
/// crate's reader follows without writing them, features it neither writes nor follows, and
/// `needs_recovery`, which is a state a filesystem is left in rather than a feature. A report
/// names those too, so that a bit ext4 defines is never reported as unknown.
///
/// ```
/// use ferrosys::ext::incompat_name;
///
/// assert_eq!(incompat_name(0x0002), Some("filetype"));
/// assert_eq!(incompat_name(0x0004), Some("needs_recovery"));
/// assert_eq!(incompat_name(0x8000_0000), None);
/// ```
#[must_use]
pub fn incompat_name(bit: u32) -> Option<&'static str> {
    if bit.count_ones() != 1 {
        return None;
    }
    Incompat::from_bits(bit)
        .names()
        .first()
        .copied()
        .or_else(|| {
            UNMODELLED_INCOMPAT
                .iter()
                .find(|(_, b)| *b == bit)
                .map(|(name, _)| *name)
        })
}

/// The `ro_compat` bits [`RoCompat`] does not model, paired with the names `dumpe2fs` prints
/// for them (observed on 1.47.0, one bit set at a time).
///
/// An `ro_compat` bit asks nothing of a reader — the word is the one a read-only mount may
/// ignore — so naming one here is diagnosis, as [`UNMODELLED_INCOMPAT`] is. The reader
/// follows `uninit_bg` and `bigalloc` where it reads a group, not through this table.
/// `orphan_present` is a state rather than a feature: a driver sets it while the orphan file
/// may hold entries, so a filesystem not unmounted cleanly carries it.
const UNMODELLED_RO_COMPAT: &[(&str, u32)] = &[
    ("uninit_bg", 0x0000_0010),
    ("quota", 0x0000_0100),
    ("bigalloc", 0x0000_0200),
    ("replica", 0x0000_0800),
    ("read-only", 0x0000_1000),
    ("project", 0x0000_2000),
    ("shared_blocks", 0x0000_4000),
    ("verity", 0x0000_8000),
    ("orphan_present", RO_COMPAT_ORPHAN_PRESENT),
];

/// `orphan_present`: the orphan file may hold inodes a mount is still to finish with. The
/// driver sets it and clears it, so it is the state of the file the `orphan_file` feature
/// gives a filesystem rather than a feature of its own.
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x0001_0000;

/// Where the superblock keeps `s_journal_uuid`, the identifier of a journal kept on another
/// device (documented).
const JOURNAL_UUID_OFFSET: usize = 0xd0;

/// Where the superblock keeps `s_journal_dev`, the number of that device (documented).
const JOURNAL_DEVICE_OFFSET: usize = 0xe4;

/// Where the superblock keeps `s_prj_quota_inum`, the inode holding the project quotas, which
/// is an ordinary number no entry names, and zero where there is none (documented).
const PROJECT_QUOTA_OFFSET: usize = 0x26c;

/// Where the superblock keeps `s_last_orphan`, the head of the list of inodes a mount is still
/// to finish with, and zero where there is none (documented).
const LAST_ORPHAN_OFFSET: usize = 0xe8;

/// The name `dumpe2fs` prints for the `ro_compat` bit `bit`, whether or not [`RoCompat`]
/// models it, or `None` when it prints none.
///
/// ```
/// use ferrosys::ext::ro_compat_name;
///
/// assert_eq!(ro_compat_name(0x0400), Some("metadata_csum"));
/// assert_eq!(ro_compat_name(0x0001_0000), Some("orphan_present"));
/// assert_eq!(ro_compat_name(0x8000_0000), None);
/// ```
#[must_use]
pub fn ro_compat_name(bit: u32) -> Option<&'static str> {
    if bit.count_ones() != 1 {
        return None;
    }
    RoCompat::from_bits(bit)
        .names()
        .first()
        .copied()
        .or_else(|| {
            UNMODELLED_RO_COMPAT
                .iter()
                .find(|(_, b)| *b == bit)
                .map(|(name, _)| *name)
        })
}

/// The `compat` bits [`Compat`] does not model, paired with the names `dumpe2fs` prints for
/// them (observed on 1.47.0, one bit set at a time).
///
/// A `compat` bit asks nothing of a reader or of a writer that does not know it, so naming one
/// here is diagnosis, as [`UNMODELLED_INCOMPAT`] is. The reader follows `sparse_super2` where it
/// places the backup groups, not through this table.
const UNMODELLED_COMPAT: &[(&str, u32)] = &[
    ("dir_prealloc", 0x0000_0001),
    ("imagic_inodes", 0x0000_0002),
    ("lazy_bg", 0x0000_0040),
    ("snapshot_bitmap", 0x0000_0100),
    ("sparse_super2", 0x0000_0200),
    ("fast_commit", 0x0000_0400),
    ("stable_inodes", 0x0000_0800),
];

/// The name `dumpe2fs` prints for the `compat` bit `bit`, whether or not [`Compat`] models
/// it, or `None` when it prints none.
///
/// ```
/// use ferrosys::ext::compat_name;
///
/// assert_eq!(compat_name(0x0004), Some("has_journal"));
/// assert_eq!(compat_name(0x0200), Some("sparse_super2"));
/// assert_eq!(compat_name(0x8000_0000), None);
/// ```
#[must_use]
pub fn compat_name(bit: u32) -> Option<&'static str> {
    if bit.count_ones() != 1 {
        return None;
    }
    Compat::from_bits(bit).names().first().copied().or_else(|| {
        UNMODELLED_COMPAT
            .iter()
            .find(|(_, b)| *b == bit)
            .map(|(name, _)| *name)
    })
}

/// Describe the unsupported `incompat` bits for an anomaly's detail: the on-disk name
/// of each feature, in ascending bit order, and any bit ext4 itself does not define
/// gathered into one hexadecimal word. All of them are what the reader cannot vouch for
/// having read correctly.
fn describe_unsupported_incompat(bits: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut undefined = 0u32;
    for i in 0..u32::BITS {
        let bit = 1u32 << i;
        if bits & bit == 0 {
            continue;
        }
        // A bit ext4 defines has a name, modelled or not; anything else belongs to no
        // feature ext4 defines, so there is no name to give it.
        if let Some(name) = incompat_name(bit) {
            parts.push(name.to_string());
        } else {
            undefined |= bit;
        }
    }
    if undefined != 0 {
        parts.push(format!("{undefined:#010x}"));
    }
    format!(
        "unsupported incompatible feature(s) {}: the reader cannot be certain it \
         interprets the on-disk format correctly",
        parts.join(", ")
    )
}

/// Direct block pointers in the classic map: `i_block[0..12]` name data blocks
/// outright, and the three words after them are one, two, and three levels of
/// indirection.
const DIRECT_BLOCKS: usize = 12;

/// Levels of indirection the classic block map reaches: single, double, and triple.
/// This bounds [`Reader::indirect_in`]'s recursion by construction.
const INDIRECT_LEVELS: u32 = 3;

/// The most logical blocks one mapping window covers, which is what makes streaming a
/// file a fixed cost: the map for a window is eight bytes per block, so 4096 blocks is
/// 32 KiB of map covering 16 MiB of file at a 4 KiB block size. A file of any length is
/// read as a succession of these rather than as one map of everything its size claims.
const MAP_WINDOW_BLOCKS: usize = 4096;

/// The most bytes one read of file data asks the source for. Blocks of a file that sit
/// next to each other on disk are read as one run rather than one block at a time, up to
/// this, so streaming a contiguous file costs one request per 256 KiB rather than one per
/// block, and the buffer a run is read into is bounded by it however long the run is.
const MAX_RUN_BYTES: usize = 256 * 1024;

/// What the reader holds of the group descriptor table and the inode tables. See
/// [`TableCache`].
const TABLE_CACHE_BYTES: usize = 256 * 1024;

/// Recently read blocks of the group descriptor table and the inode tables, the least
/// recently used given up first.
///
/// It holds those two tables and nothing else. They are what a walk reads once per inode —
/// the descriptor that places the inode's table, then the inode itself — and one block of
/// either serves many inodes: sixteen 256-byte inodes, or sixty-four 64-byte descriptors, in
/// a 4 KiB block. Held, two reads per inode become one read per table block. Directory
/// blocks, extent nodes, and file data are each read once by a walk and pass it by; holding
/// them would only push the table blocks out.
///
/// Every byte it returns was read from the source as an uncached read would have read it,
/// and the source does not change under a reader, so nothing it holds goes stale.
type TableCache = crate::cache::BlockCache<Vec<u8>>;

/// The table cache a reader at `block_size` holds: [`TABLE_CACHE_BYTES`] of blocks, and never
/// fewer than four, so a 64 KiB block size still keeps a descriptor block and an inode table
/// block apiece with room to spare.
fn table_cache(block_size: usize) -> TableCache {
    TableCache::within(TABLE_CACHE_BYTES, block_size, 4)
}

/// A directory's hash index, as far as opening it: the directory's block map, its root
/// block, how many levels sit below the root, and how its names hash.
struct DirIndex {
    blocks: Vec<u64>,
    root: Vec<u8>,
    levels: u8,
    version: crate::hash::HashVersion,
    signedness: crate::hash::HashSignedness,
    /// What each block the index leads to is held to as it is read.
    seal: Option<Seal>,
}

/// A descent through a hash index: each level's entries, and the one followed.
type IndexPath = Vec<(Vec<DxEntry>, usize)>;

/// A leaf a scan has held to a hash range: its physical block, the range's two ends, and how
/// the names in it are hashed and read. Two directories naming one block for one range ask
/// the same question of it, so a scan asks it once.
type JudgedLeaf = (
    u64,
    u32,
    Option<u32>,
    crate::hash::HashVersion,
    crate::hash::HashSignedness,
    Names,
);

/// What a directory's hash index says about one name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Indexed {
    /// A leaf the index leads to holds the name, under this inode, recording this type.
    Found(u32, FileType),
    /// The leaves the index leads to do not hold the name.
    Absent,
    /// The directory has no index this reader can follow.
    Unusable,
}

/// Where moving to the next leaf of a hash index arrived.
enum Step {
    /// At a leaf, whose range begins at this hash.
    Leaf(u32),
    /// Past the last leaf.
    End,
    /// At a block that is not an index node.
    Unusable,
}

/// A stretch of a mapping window: `len` of its entries from index `at`, which are either
/// all holes (`phys` zero) or name consecutive physical blocks from `phys`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Run {
    at: usize,
    phys: u64,
    len: usize,
}

/// Split a window's map into [`Run`]s, none longer than `max` blocks. `max` of zero is
/// taken as one.
fn runs(map: &[u64], max: usize) -> Vec<Run> {
    let max = max.max(1);
    let mut out: Vec<Run> = Vec::new();
    for (at, &phys) in map.iter().enumerate() {
        if let Some(run) = out.last_mut() {
            let continues = if run.phys == 0 {
                phys == 0
            } else {
                phys != 0 && run.phys.checked_add(run.len as u64) == Some(phys)
            };
            if continues && run.len < max {
                run.len += 1;
                continue;
            }
        }
        out.push(Run { at, phys, len: 1 });
    }
    out
}

/// The number of logical blocks a file can address: a logical block number is 32
/// bits wide in both the extent (`ee_block`) and classic maps, so a file spans at
/// most 2^32 blocks whatever its `i_size` claims. This is the ceiling a logical
/// offset is bounded by, distinct from the physical block count a block *number* is
/// bounded by — the distinction a sparse file turns on, where a high logical offset
/// is valid over a filesystem far smaller than the offset.
const MAX_LOGICAL_BLOCKS: u64 = 1 << 32;

use crate::policy::MAX_PATH;

/// The fewest bytes one directory record can occupy: the eight-byte header plus a name of
/// at least one byte, rounded up to the four-byte alignment every `rec_len` obeys.
///
/// This is [`min_rec_len(1)`](crate::ondisk::min_rec_len), which is where that rule is
/// spelled; the value appears again here because it divides a `u64` and the rule's
/// function is not `const`. A unit test holds the two equal, so a change to the record
/// header or to the alignment cannot move one without moving the other.
///
/// Every name a well-formed filesystem holds costs at least this much of its own blocks,
/// which is what turns the source's length into a bound on how many names it can
/// describe — and what makes that bound one no well-formed image reaches.
pub const MIN_DIRENT_LEN: u64 = 12;

/// Whether an inode is a directory (`S_IFDIR`).
fn is_dir(inode: &Inode) -> bool {
    inode.mode & 0o170000 == 0o040000
}

/// Whether an inode is a symbolic link (`S_IFLNK`).
fn is_symlink(inode: &Inode) -> bool {
    inode.mode & 0o170000 == 0o120000
}

/// Whether a mode's type bits name one of the seven file types an inode can be.
fn names_a_file_type(mode: u16) -> bool {
    matches!(
        mode & 0o170000,
        0o040000 | 0o100000 | 0o120000 | 0o020000 | 0o060000 | 0o010000 | 0o140000
    )
}

/// Which inodes the inode bitmaps mark in use, group by group, as a scan read them.
///
/// One bit per inode, for each group whose bitmap marks any in use, so what this holds is
/// at most what the bitmaps themselves occupy on the source.
struct InodeUse {
    /// `s_inodes_per_group`.
    per_group: u32,
    /// Each group the scan asked about, in order.
    groups: Vec<GroupUse>,
}

/// One group's answer.
enum GroupUse {
    /// The bitmap did not read, so nothing is known of the group's inodes.
    Unread,
    /// No inode of the group is in use.
    Empty,
    /// The inodes in use, a bit each, the group's first inode at bit 0.
    Bits(Box<[u8]>),
}

impl InodeUse {
    fn new(per_group: u32) -> Self {
        Self {
            per_group: per_group.max(1),
            groups: Vec::new(),
        }
    }

    /// Record the next group's in-use inodes, or that its bitmap did not read.
    fn push(&mut self, numbers: Option<&[u32]>) {
        let group = self.groups.len() as u64;
        self.groups.push(match numbers {
            None => GroupUse::Unread,
            Some([]) => GroupUse::Empty,
            Some(numbers) => {
                let mut bits = vec![0u8; self.per_group.div_ceil(8) as usize].into_boxed_slice();
                let first = group * u64::from(self.per_group) + 1;
                for &n in numbers {
                    // Every number is one this group's bitmap yielded, so it is within it.
                    let i = (u64::from(n) - first) as usize;
                    bits[i / 8] |= 1 << (i % 8);
                }
                GroupUse::Bits(bits)
            }
        });
    }

    /// The in-use inodes of `group`, ascending, or nothing where its bitmap did not read.
    fn numbers(&self, group: u32) -> Vec<u32> {
        let Some(GroupUse::Bits(bits)) = self.groups.get(group as usize) else {
            return Vec::new();
        };
        let first = u64::from(group) * u64::from(self.per_group) + 1;
        set_bits(bits, u64::from(self.per_group))
            .map(|i| (first + i) as u32)
            .collect()
    }

    /// What a bitmap the scan read says of `inode`: whether it is in use, or `None` for an
    /// inode of a group whose bitmap did not read or that the scan did not reach.
    fn use_of(&self, inode: u32) -> Option<bool> {
        if inode == 0 {
            return None;
        }
        let i = (inode - 1) % self.per_group;
        match self.groups.get(((inode - 1) / self.per_group) as usize) {
            None | Some(GroupUse::Unread) => None,
            Some(GroupUse::Empty) => Some(false),
            Some(GroupUse::Bits(bits)) => Some(bits[(i / 8) as usize] & (1 << (i % 8)) != 0),
        }
    }

    /// Whether a bitmap the scan read marks `inode` in use.
    fn marks_in_use(&self, inode: u32) -> bool {
        self.use_of(inode) == Some(true)
    }

    /// Whether a bitmap the scan read marks `inode` free.
    fn marks_free(&self, inode: u32) -> bool {
        self.use_of(inode) == Some(false)
    }
}

/// The runs of blocks a filesystem keeps its own structures in, as its superblock and its
/// descriptors place them: in order, with runs that touch made one.
#[derive(Default)]
struct Structures {
    runs: Vec<std::ops::Range<u64>>,
}

impl Structures {
    /// Order `placed` and join the runs that touch, answering beside them the first block of
    /// each run that another was already placed over.
    fn of(mut placed: Vec<std::ops::Range<u64>>) -> (Self, Vec<u64>) {
        placed.sort_unstable_by_key(|run| (run.start, run.end));
        let mut runs: Vec<std::ops::Range<u64>> = Vec::new();
        let mut overlaps = Vec::new();
        for run in placed {
            match runs.last_mut() {
                Some(last) if run.start <= last.end => {
                    if run.start < last.end {
                        overlaps.push(run.start);
                    }
                    last.end = last.end.max(run.end);
                }
                _ => runs.push(run),
            }
        }
        (Self { runs }, overlaps)
    }

    /// The runs that meet `range`, in order.
    fn within(&self, range: std::ops::Range<u64>) -> impl Iterator<Item = std::ops::Range<u64>> {
        let first = self.runs.partition_point(|run| run.end <= range.start);
        self.runs[first..]
            .iter()
            .take_while(move |run| run.start < range.end)
            .map(move |run| run.start.max(range.start)..run.end.min(range.end))
    }

    /// The first block of `range` that is the filesystem's own, where one is.
    fn first_in(&self, range: std::ops::Range<u64>) -> Option<u64> {
        self.within(range).next().map(|run| run.start)
    }
}

/// How many directory entries name each inode, counted as a scan reads the directories: every
/// entry, the two a directory opens with among them, as an inode's link count counts them.
///
/// Only an inode a bitmap the scan read marks in use is counted, since a count is held to no
/// other inode's link count. That is what bounds the count by the image: a group is counted in
/// only where its bitmap is one the source holds, however many groups the entries name.
struct References {
    /// `s_inodes_per_group`.
    per_group: u32,
    /// The inodes named, a bit each, for each group an entry named one of in use.
    named: HashMap<u32, Box<[u8]>>,
    /// The entries past the first that name an inode, for one more than one does.
    more: HashMap<u32, u32>,
    /// How many inodes name each attribute block.
    attribute_blocks: BTreeMap<u64, u32>,
    /// Whether every entry of every directory was counted. What names an inode is not known
    /// where one was not.
    whole: bool,
}

impl References {
    fn new(per_group: u32) -> Self {
        Self {
            per_group: per_group.max(1),
            named: HashMap::new(),
            more: HashMap::new(),
            attribute_blocks: BTreeMap::new(),
            whole: true,
        }
    }

    /// Count an entry naming `inode`, which is one the filesystem has, where `in_use` marks it
    /// in use.
    fn add(&mut self, inode: u32, in_use: &InodeUse) {
        if !in_use.marks_in_use(inode) {
            return;
        }
        let at = inode.saturating_sub(1);
        let bits = self
            .named
            .entry(at / self.per_group)
            .or_insert_with(|| vec![0; self.per_group.div_ceil(8) as usize].into());
        let (byte, bit) = (
            (at % self.per_group / 8) as usize,
            1 << (at % self.per_group % 8),
        );
        if bits[byte] & bit == 0 {
            bits[byte] |= bit;
        } else {
            *self.more.entry(inode).or_default() += 1;
        }
    }

    /// How many entries name `inode`.
    fn count(&self, inode: u32) -> u32 {
        let at = inode.saturating_sub(1);
        let named = self.named.get(&(at / self.per_group)).is_some_and(|bits| {
            bits[(at % self.per_group / 8) as usize] & (1 << (at % self.per_group % 8)) != 0
        });
        u32::from(named) + self.more.get(&inode).copied().unwrap_or(0)
    }
}

/// What one inode's map names, held to the filesystem's own structures as a scan walks it.
struct MappedBlocks<'a> {
    structures: &'a Structures,
    /// The first block named that the filesystem keeps for itself.
    met: Option<u64>,
    /// The blocks an allocation takes at a time: a cluster's.
    cluster: u64,
    /// The blocks of data the map names.
    data: u64,
    /// The clusters what the inode holds is in.
    clusters: u64,
    /// The cluster the last block of data is in. Two runs of one file are in one cluster where
    /// they are neighbours in it.
    last: Option<u64>,
    /// Where each block the map names is kept, for a walk that asks which blocks are a file's.
    claims: Option<&'a mut Claims>,
}

impl MappedBlocks<'_> {
    /// Hold the `len` blocks of data from `start`, which the map names.
    fn hold_data(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.hold(start, len);
        self.data = self.data.saturating_add(len);
        let first = start / self.cluster;
        let last = start.saturating_add(len - 1) / self.cluster;
        let shared = self.cluster > 1 && self.last == Some(first);
        let taken = last - first + u64::from(!shared);
        self.clusters = self.clusters.saturating_add(taken);
        self.last = Some(last);
    }

    /// Hold block `block`, which the map or the inode's attributes are kept in. It takes a
    /// cluster of its own.
    fn hold_own(&mut self, block: u64) {
        self.hold(block, 1);
        self.clusters = self.clusters.saturating_add(1);
        if let Some(claims) = &mut self.claims {
            claims.maps.push(block);
        }
    }

    /// Hold the `len` blocks from `start` to being none of the filesystem's own.
    fn hold(&mut self, start: u64, len: u64) {
        if self.met.is_none() {
            self.met = self.structures.first_in(start..start.saturating_add(len));
        }
        if let Some(claims) = &mut self.claims {
            claims.add(start, len);
        }
    }
}

/// What a scan learns of an inode's attributes that what it holds the inode to next rests on.
struct AttributesScanned {
    /// Whether the attribute block could not be fetched.
    block_unread: bool,
    /// The clusters the values kept in inodes of their own take, where the attributes read.
    value_clusters: Option<u64>,
}

/// The tree the directories of a filesystem make, as a scan reads them one by one: which
/// directory names which, against what each one's `..` says.
struct Parentage {
    /// The directories an entry has named, the root among them: no entry names it, so one that
    /// does is its second name.
    named: HashSet<u32>,
    /// What names every inode, directory or not.
    references: References,
    /// The directories of which one half has been read and not the other.
    half: HashMap<u32, Half>,
    /// The type of file each inode asked about is.
    types: FileTypes,
}

/// One half of what ties a directory to its parent.
#[derive(Clone, Copy)]
enum Half {
    /// The directory that names it.
    NamedBy(u32),
    /// The inode its `..` names.
    Up(u32),
}

impl Parentage {
    /// Record one half of what ties directory `dir` to its parent, and answer the fault the
    /// two make where the other was recorded before it and they disagree.
    fn tie(&mut self, dir: u32, half: Half) -> Option<ReadError> {
        let (expected, found) = match (self.half.remove(&dir), half) {
            (Some(Half::NamedBy(by)), Half::Up(up)) | (Some(Half::Up(up)), Half::NamedBy(by)) => {
                (by, up)
            }
            _ => {
                self.half.insert(dir, half);
                return None;
            }
        };
        (expected != found).then_some(ReadError::DotEntryTarget {
            name: "..",
            found,
            expected,
        })
    }
}

/// The file type each inode's mode records, for the inodes whose table blocks a scan has read to
/// ask one.
///
/// An index puts a directory's names in the order of their hashes, so the inodes they name are
/// all over the inode tables. What one table block holds is therefore taken from it whole, and
/// a scan reads each at most once for this however the names are ordered. Four bits an inode, for
/// the table blocks read, is a small part of what those blocks occupy on the source.
#[derive(Default)]
struct FileTypes(HashMap<u32, u64>);

impl FileTypes {
    /// The inodes one entry holds.
    const EACH: u32 = 16;
    /// What stands for an inode whose table block has not been read. It is no file type.
    const UNREAD: u64 = 0xf;

    /// Which entry inode `number` is in, and how far up it.
    fn place(number: u32) -> (u32, u32) {
        let at = number.saturating_sub(1);
        (at / Self::EACH, at % Self::EACH * 4)
    }

    /// The type bits of inode `number`'s mode, or zero where they name no type of file, and
    /// `None` where they are not known.
    fn get(&self, number: u32) -> Option<u16> {
        let (entry, up) = Self::place(number);
        let held = self.0.get(&entry)? >> up & 0xf;
        (held != Self::UNREAD).then_some((held as u16) << 12)
    }

    /// Keep what `mode`, which is inode `number`'s, says of its type.
    fn set(&mut self, number: u32, mode: u16) {
        let (entry, up) = Self::place(number);
        let bits = if names_a_file_type(mode) {
            u64::from(mode >> 12)
        } else {
            0
        };
        let held = self.0.entry(entry).or_insert(u64::MAX);
        *held = *held & !(0xf << up) | bits << up;
    }
}

/// What a scan knows of the inodes a directory entry may name, which a read does not ask.
#[derive(Clone, Copy)]
struct ScannedInodes<'a> {
    /// The groups whose descriptors mark their inodes uninitialized.
    uninit_groups: &'a HashSet<u32>,
    /// What the inode bitmaps mark in use.
    in_use: &'a InodeUse,
}

/// Whether an inode is a regular file (`S_IFREG`). `large_file` is the feature of a *file*
/// past 2 GiB (the documentation's Super Block page), so it is asked of these alone.
fn is_regular(inode: &Inode) -> bool {
    inode.mode & 0o170000 == 0o100000
}

/// Whether an inode keeps its content inline, in its block area and `system.data` attribute.
fn is_inline(inode: &Inode) -> bool {
    inode.flags.contains(InodeFlags::INLINE_DATA)
}

/// An inline inode's `system.data` value: what its content holds past the 60-byte block area.
fn inline_extension(inode: &Inode) -> Result<Vec<u8>, ReadError> {
    let found = parse_inline_stored(&inode.inline_xattr)?
        .into_iter()
        .find(|entry| entry.index == 7 && entry.name == b"system.data");
    match found {
        Some(StoredXattr {
            value: XattrValue::Here(value),
            ..
        }) => Ok(value),
        Some(_) => Err(ReadError::BadInlineData {
            fault: "its system.data names an inode of its own",
        }),
        None => Err(ReadError::BadInlineData {
            fault: "it has no system.data attribute",
        }),
    }
}

/// The regions an inline directory keeps its entries in: its block area past the parent's
/// inode number in its first four bytes, then its `system.data` value. Each is a run of
/// entries of its own, which no entry spans and no checksum tail ends; the directory stores
/// no `.` or `..` entry, its parent being that number.
///
/// Beside them, what keeps the second from being read, where something does: it is empty then.
///
/// Documented: the parent's number, the 56-byte array, and `system.data` as a second array.
/// Observed (Linux 7.1): the last entry of each region runs to its end, and neither holds a
/// dot entry.
fn inline_dir_regions(inode: &Inode) -> ([Vec<u8>; 2], Option<ReadError>) {
    let (second, fault) = match inline_extension(inode) {
        Ok(second) => (second, None),
        Err(fault) => (Vec::new(), Some(fault)),
    };
    ([inode.block[4..].to_vec(), second], fault)
}

/// The inode number inline directory `inode` records as its parent's.
fn inline_parent(inode: &Inode) -> u32 {
    get_u32(&inode.block, 0)
}

/// Where the parent inline directory `inode` records is not the directory that names it, as
/// far as `whose` knows that one.
fn inline_parent_fault(inode: &Inode, whose: Whose) -> Option<ReadError> {
    let found = inline_parent(inode);
    let expected = whose.parent.filter(|&expected| expected != found)?;
    Some(ReadError::DotEntryTarget {
        name: "..",
        found,
        expected,
    })
}

/// What a directory's entry names are: the names themselves, or ciphertext standing for
/// them.
///
/// The framing of an encrypted directory's entries — the inode each names, its record
/// length, its type — is stored as it is in any other, and a scan holds it to the same
/// rules. Its names are not: a name of ciphertext may hold any byte, a separator and a NUL
/// among them, so the rule that a name holds neither is not one it can break.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Names {
    /// The names are the names.
    Plain,
    /// The names are ciphertext.
    Ciphertext,
}

impl Names {
    /// What `dir`'s names are.
    fn of(dir: &Inode) -> Self {
        if dir.flags.contains(InodeFlags::ENCRYPT) {
            Names::Ciphertext
        } else {
            Names::Plain
        }
    }
}

/// The length below which a symlink's target is the `i_block` area's own bytes: the area's
/// sixty.
const TARGET_IN_BLOCK_AREA_BELOW: u64 = 60;

/// Whether a symlink's target is kept in the inode's `i_block` area rather than in a data
/// block.
///
/// The format decides it by the target's length: a target shorter than the area's sixty
/// bytes is stored there, and a longer one in a data block (the ext4 documentation's
/// "The Contents of inode.i_block", Symbolic Links). A Linux kernel writes every link that
/// way, at one, 59, 60, 61 and 200 bytes, on 1 KiB, 4 KiB, `bigalloc` and `ea_inode`
/// filesystems, with and without attributes (observed). What the inode is charged for
/// decides nothing: an attribute block, a whole `bigalloc` cluster for one, and the blocks
/// of a value kept in an inode of its own are all counted in `i_blocks` of a link whose
/// target is in the area.
///
/// An area carrying the extents flag is an extent tree whatever the size says, so a link
/// that carries it keeps its target in the blocks the tree maps. No tool writes a short
/// target that way (every link observed above the area's length carries the flag, and none
/// below it does), so it is a size field gone wrong, and reading the area would hand back
/// the tree's header as a filename.
fn target_in_block_area(inode: &Inode) -> bool {
    inode.size < TARGET_IN_BLOCK_AREA_BELOW && !inode.flags.contains(InodeFlags::EXTENTS)
}

/// Whether an inode's `i_block` area maps data blocks at all.
///
/// The format uses the area for block indexing in a regular file and a directory, and for
/// other purposes in everything else (the ext4 documentation's "The Contents of
/// inode.i_block"): a symlink's target where it is short enough, a device's numbers, and
/// nothing at all in a FIFO or a socket. A symlink whose target is in a data block maps
/// that block. Walking any other area as a map would read a filename or a device number as
/// a list of block numbers.
fn maps_data(inode: &Inode) -> bool {
    // An inline inode's block area holds its content, never a mapping.
    if is_inline(inode) {
        return false;
    }
    match inode.mode & 0o170000 {
        0o100000 | 0o040000 => true,              // regular file, directory
        0o120000 => !target_in_block_area(inode), // a target in a data block
        _ => false,
    }
}

/// The most blocks that a directory's size covers and its map leaves out which are given a place.
/// A sound directory has none, and a size can say that there are as many as the image has blocks.
const HOLES_PLACED: usize = 1024;

/// The blocks of a directory, as its map gives them and as its size counts them.
struct DirectoryMap {
    /// The physical block of each logical block the size covers, and zero for one that maps
    /// to none, up to the [`HOLES_PLACED`] of those. An index addresses these by their position.
    blocks: Vec<u64>,
    /// The physical blocks mapped past those, in logical order: none, on a directory whose size
    /// is right.
    past: Vec<u64>,
    /// Where the two disagree, or where the map does not read.
    fault: Option<ReadError>,
    /// The blocks this directory maps, and the ones its map is kept in: what is held to the
    /// blocks the filesystem has. Its size is no part of it, so a size that is wrong costs the
    /// other directories nothing.
    claimed: u64,
    /// Where a block the size covers was found by listed bytes.
    doubts: Vec<Doubt>,
}

/// Bytes a read was given that are in one of the ranges its reader was told are bad.
struct Met {
    /// The listed bytes, where they lie in the image.
    range: crate::BadRange,
    /// How far into the bytes the read asked for they begin.
    at: u64,
}

/// A run of the bytes a read asked for, and where the source holds it.
struct Piece {
    /// How far into the bytes asked for it begins.
    into: u64,
    /// Where it lies, counted from the filesystem's first byte.
    stored: u64,
    len: u64,
}

/// Logical blocks of a file whose places were read from listed bytes.
struct Doubt {
    blocks: std::ops::Range<u64>,
    range: crate::BadRange,
}

/// What the blocks one inode maps are held to as a read loads them: the inode they belong
/// to, and the seed their checksums continue from, which is the filesystem seed folded with
/// that inode's number and generation.
#[derive(Clone, Copy)]
struct Seal {
    /// The inode the blocks belong to, which a deviation in one is named by.
    number: u32,
    /// The seed an extent node's or a directory block's checksum continues from.
    seed: u32,
}

/// How much of a classic block map a read of it is after.
#[derive(Clone)]
struct Reach {
    /// The logical blocks asked for. A mapping block whose span misses them is not read.
    window: std::ops::Range<u64>,
    /// How many of them holding data end the read, once found.
    most: usize,
    /// The inode whose size check the read is, where it is one.
    tail_of: Option<u32>,
}

/// Where in a file's classic block map a mapping block hangs: the first logical block its span
/// covers, and how many levels above the data it is.
type MapPlace = (u64, u32);

/// What a read of a classic block map has found.
struct Found<'f> {
    /// Each indirect block followed, and where it was met.
    nodes: &'f mut HashMap<u64, MapPlace>,
    /// Given each logical block holding data and the physical block it is, in logical order.
    place: &'f mut dyn FnMut(u64, u64),
    /// How many more of them the read is after.
    left: usize,
    /// What each slot in listed bytes maps.
    doubts: &'f mut Vec<Doubt>,
}

impl Found<'_> {
    /// Take logical block `logical`, which holds data at `physical`.
    fn take(&mut self, logical: u64, physical: u64) {
        (self.place)(logical, physical);
        self.left -= 1;
    }
}

/// The indirect blocks the reads of one file's content have followed, and where each was met.
///
/// A file is read a window at a time, and a map that names one mapping block in two places may
/// name it in two windows, neither of which sees the other. What the windows before it followed
/// is what a window's own read is held to. It is kept for the file read last, so what it holds
/// is bounded by that file's mapping blocks.
#[derive(Default)]
struct FollowedMap {
    /// The inode's number and its block area, which is the root of its map.
    of: Option<(u32, [u8; Inode::BLOCK_BYTES])>,
    nodes: HashMap<u64, MapPlace>,
}

/// What one walk of an extent tree carries down it.
struct TreeWalk {
    /// What each node read is held to.
    seal: Option<Seal>,
    /// The nodes the walk has reached. A well-formed tree reaches each once, so one reached
    /// twice is a cycle or a fan-out, and refusing it bounds the walk to the blocks that exist.
    visited: HashSet<u64>,
    /// The inode whose size check the walk is, where it is one: each node it reads is one no
    /// other inode's map holds ([`Reader::claim_tail_node`]).
    tail_of: Option<u32>,
    /// The initialized blocks at or after the window's start the walk is after. It descends no
    /// further subtree once it has found them.
    wanted: u64,
    /// The initialized blocks at or after the window's start it has found.
    found: u64,
    /// The inode whose tree it is, where the read knows it, and zero where it does not.
    inode: u32,
    /// What each node read from listed bytes maps.
    doubts: Vec<Doubt>,
}

impl TreeWalk {
    fn new(inode: &Inode, seal: Option<Seal>, tail_of: Option<u32>, wanted: u64) -> Self {
        Self {
            seal,
            visited: HashSet::new(),
            tail_of,
            wanted,
            found: 0,
            inode: inode.number,
            doubts: Vec::new(),
        }
    }
}

/// Where the directory block at logical block `logical` keeps its entry count, where it is a
/// hash-tree index block, or `None` for a block of entries: the root, at block zero of a
/// directory whose index begins there, or one of the `interior` nodes its index leads through.
fn index_count_offset(logical: u64, root_indexed: bool, interior: &HashSet<u64>) -> Option<usize> {
    if logical == 0 && root_indexed {
        Some(DX_ROOT_COUNT_OFFSET)
    } else if interior.contains(&logical) {
        Some(DX_NODE_COUNT_OFFSET)
    } else {
        None
    }
}

/// A directory block's checksum as it is stored, and the runs of bytes it covers, in the order it
/// covers them.
type DirBlockChecksum<'b> = (u32, [&'b [u8]; 3]);

/// The checksum the directory block `block` stores, with what it covers, or `None` for a block too short to hold one. `count_offset` is where a hash-tree index
/// block keeps its entry count, and `None` for a block of entries.
///
/// # Errors
///
/// [`ReadError::Parse`] for an index block whose count or limit puts what is covered, or the
/// checksum, past the block.
fn dir_block_checksum(
    block: &[u8],
    count_offset: Option<usize>,
) -> Result<Option<DirBlockChecksum<'_>>, ReadError> {
    let Some(count_offset) = count_offset else {
        if block.len() < DIR_TAIL_LEN + 4 {
            return Ok(None);
        }
        let covered = &block[..block.len() - DIR_TAIL_LEN];
        return Ok(Some((get_u32(block, block.len() - 4), [covered, &[], &[]])));
    };
    let limit = usize::from(get_u16(block, count_offset));
    let count = usize::from(get_u16(block, count_offset + 2));
    let covered = count_offset + DX_ENTRY_LEN * count;
    let tail = dx_tail_offset(count_offset, limit);
    // The checksum sits in the last word of the `DX_TAIL_LEN`-byte tail, read
    // at `tail + 4` as bytes [tail+4, tail+8), so the block must reach
    // `tail + DX_TAIL_LEN`. A stored `limit` or `count` that puts either past
    // the block is a fault, not a block to wave through: a tail that cannot be
    // placed fails verification, and a clean answer here would leave every byte of
    // the block unverified — the one corruption
    // shape this pass would otherwise never speak to, since the fields that
    // place the tail are inside what the checksum covers.
    if covered > block.len() || tail + DX_TAIL_LEN > block.len() {
        let (field, value) = if tail + DX_TAIL_LEN > block.len() {
            ("limit", limit)
        } else {
            ("count", count)
        };
        return Err(ReadError::Parse(ParseError::InvalidField {
            structure: "DxCountLimit",
            field,
            value: value as u64,
        }));
    }
    // The tail is folded as its own bytes up to `dt_checksum`, then four
    // zeros standing in for that field. Only the checksum word is treated as
    // absent; `dt_reserved` before it is covered as it lies on disk, so an
    // image that leaves anything there still verifies. That is why this is not
    // one of `csum`'s shared recipes: the writer folds the tail it wrote, and
    // one function could not be both without rejecting healthy foreign images.
    const ABSENT: [u8; DX_TAIL_LEN - DX_CHECKSUM_OFFSET] = [0; DX_TAIL_LEN - DX_CHECKSUM_OFFSET];
    Ok(Some((
        get_u32(block, tail + DX_CHECKSUM_OFFSET),
        [
            &block[..covered],
            &block[tail..tail + DX_CHECKSUM_OFFSET],
            &ABSENT,
        ],
    )))
}

/// How many bytes of the extent node in `block` a read of it rests on: its header and the
/// entries the header counts.
fn node_length(block: &[u8]) -> u64 {
    /// The size of the header and of an entry, each.
    const ENTRY: usize = 12;
    let entries = usize::from(crate::bytes::get_u16(block, 2));
    (ENTRY * (entries + 1)).min(block.len()) as u64
}

/// What an inode maps from some logical block on, as far as its map reads.
struct Mapped {
    /// Each logical block holding data, beside the physical block it is, in logical order.
    blocks: Vec<(u64, u64)>,
    /// How many mapping blocks finding them named.
    nodes: u64,
    /// Where the map stopped reading, where it did.
    fault: Option<ReadError>,
    /// The blocks found by listed bytes, or not found for what those bytes hold.
    doubts: Vec<Doubt>,
}

/// Which of a directory record's faults one is: the record does not frame, its name is one
/// no directory could hold, the inode it names is not one a file of the filesystem has in use,
/// its type is none the format defines, or it is not the dot entry the format puts where it
/// is, or is one where the format puts none.
#[derive(Clone, Copy, Debug)]
enum RecordFault {
    Framing,
    Name,
    Reference,
    Type,
    Dot,
}

/// The directory a run of records belongs to, as far as the read of it knows: what its dot
/// entries are held to naming.
///
/// A caller that hands an [`Inode`] to be listed says nothing of which inode it is, and a
/// lookup reaches a directory without a listing of its parent, so either may be unknown.
#[derive(Clone, Copy, Default)]
struct Whose {
    /// The directory's own inode number.
    own: Option<u32>,
    /// The number of the directory that names it, which is the root's own for the root.
    parent: Option<u32>,
}

/// Where a run of directory records is, as what is kept of a fault in it says.
#[derive(Clone, Copy)]
struct Records<'p> {
    /// The directory's inode number, or zero where the read does not know it.
    number: u32,
    /// The directory's path, where a walk reached it by one: empty for the root.
    path: Option<&'p [u8]>,
    /// The block the run is, or `None` for one kept in the inode.
    block: Option<u64>,
}

impl Records<'_> {
    /// `anomaly`, with the directory's path in front of what it says, where the read knows it.
    fn name(self, mut anomaly: Anomaly) -> Anomaly {
        if let Some(path) = self.path {
            anomaly.detail = crate::walk::said_of(path, &anomaly.detail);
        }
        anomaly
    }
}

/// Where a run of directory records sits in its directory, which is what decides whether its
/// dot entries belong there.
#[derive(Clone, Copy)]
enum Place {
    /// The directory's first block, which opens with its `.` and its `..`.
    First(Whose),
    /// Any other run of records, which holds neither.
    Later,
}

impl Place {
    /// The place of the block at logical block `logical` of the directory `whose` is.
    fn of_block(logical: u64, whose: Whose) -> Self {
        if logical == 0 {
            Place::First(whose)
        } else {
            Place::Later
        }
    }

    /// What the record at `index` of the run breaks of the rule its place states, where it
    /// breaks one: `inode` and `name` are the record's.
    fn fault(self, index: usize, inode: u32, name: &[u8]) -> Option<ReadError> {
        if let Place::First(whose) = self {
            let opening = [
                (".", whose.own, "the directory's first entry is not its `.`"),
                (
                    "..",
                    whose.parent,
                    "the directory's second entry is not its `..`",
                ),
            ];
            if let Some(&(dot, expected, fault)) = opening.get(index) {
                if inode == 0 || name != dot.as_bytes() {
                    return Some(ReadError::BadDotEntry { fault });
                }
                return expected
                    .filter(|&expected| expected != inode)
                    .map(|expected| ReadError::DotEntryTarget {
                        name: dot,
                        found: inode,
                        expected,
                    });
            }
        }
        if inode == 0 {
            return None;
        }
        let fault = match name {
            b"." => "a `.` entry sits where the format puts none",
            b".." => "a `..` entry sits where the format puts none",
            _ => return None,
        };
        Some(ReadError::BadDotEntry { fault })
    }
}

/// The bytes of the directory block `block` that a listing rests on: each record's header, and
/// its name where it names an inode, and everything from a record that does not frame on. What
/// lies between one record's name and the next record says nothing.
fn listing_rests_on(block: &[u8]) -> Vec<std::ops::Range<u64>> {
    /// A record's inode, length, name length and type.
    const HEADER: usize = 8;
    let mut held = Vec::new();
    let mut off = 0;
    while off < block.len() {
        let end = match DirEntry::read_from(&block[off..], block.len()) {
            Ok((entry, rec_len)) if rec_len != 0 => {
                let named = if entry.inode == 0 {
                    0
                } else {
                    entry.name.len()
                };
                held.push(off as u64..(off + HEADER + named) as u64);
                off + rec_len
            }
            _ => {
                held.push(off as u64..block.len() as u64);
                block.len()
            }
        };
        off = end;
    }
    held
}

/// What a multiple-mount protection sequence other than the clean one says, in the terms the
/// pinned `e2fsck` reads it in (observed).
fn mmp_state(sequence: u32) -> &'static str {
    match sequence {
        MMP_SEQ_FSCK => "a checker was running",
        0..=MMP_SEQ_MAX => "a host had the filesystem open",
        _ => "a value the format gives no meaning",
    }
}

/// The subsystem a deviation was found in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Category {
    /// The primary or a backup superblock.
    Superblock,
    /// The group descriptor table.
    GroupDescriptor,
    /// A block or inode bitmap.
    Bitmap,
    /// An inode.
    Inode,
    /// An inode's extent tree.
    ExtentTree,
    /// A directory block or its hash-tree index.
    Directory,
    /// An extended-attribute block or inline set.
    Xattr,
    /// The journal.
    Journal,
    /// The orphan file, which records the inodes awaiting deletion.
    Orphan,
    /// The blocks a file's content is stored in.
    Data,
    /// The source the filesystem is read from, rather than the filesystem: a read the
    /// source failed for a reason other than ending. A scan holds these apart from its
    /// findings, as [`source_failures`](crate::ScanReport::source_failures).
    Source,
}

impl Category {
    /// The lowercase name of this subsystem, for a rendered report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Superblock => "superblock",
            Category::GroupDescriptor => "group descriptor",
            Category::Bitmap => "bitmap",
            Category::Inode => "inode",
            Category::ExtentTree => "extent tree",
            Category::Directory => "directory",
            Category::Xattr => "xattr",
            Category::Journal => "journal",
            Category::Orphan => "orphan",
            Category::Data => "data",
            Category::Source => "source",
        }
    }
}

crate::naming::serialize_as_name!(Category);

/// Where in the image a deviation sits. Every field is optional: a deviation carries
/// only the coordinates that locate it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Location {
    /// Block number, when the deviation is block-addressed.
    pub block: Option<u64>,
    /// Group number, when the deviation is group-addressed.
    pub group: Option<u32>,
    /// Inode number, when the deviation is inode-addressed.
    pub inode: Option<u32>,
}

impl Location {
    /// This location with any coordinate `other` carries that this one does not.
    ///
    /// A deviation knows where it is in its own terms — an out-of-range block reference
    /// knows its block — and the walk that met it knows the rest. Merging rather than
    /// replacing is what keeps the more specific of the two.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self {
            block: match self.block {
                Some(b) => Some(b),
                None => other.block,
            },
            group: match self.group {
                Some(g) => Some(g),
                None => other.group,
            },
            inode: match self.inode {
                Some(i) => Some(i),
                None => other.inode,
            },
        }
    }

    /// A location naming an inode and nothing else.
    #[must_use]
    pub const fn at_inode(inode: u32) -> Self {
        Self {
            block: None,
            group: None,
            inode: Some(inode),
        }
    }

    /// A location naming a group and nothing else.
    #[must_use]
    pub const fn at_group(group: u32) -> Self {
        Self {
            block: None,
            group: Some(group),
            inode: None,
        }
    }
}

/// A typed deviation from what this crate would emit, carrying its severity, the
/// subsystem it was found in, where it sits, and a human description.
///
/// This is ext's structured value, and it stays ext's: the subsystem is a [`Category`]
/// rather than a word, and the place is a group, an inode, and a block rather than a byte
/// offset, because those are what a consumer reasoning about an ext4 image acts on.
///
/// Rendering goes through [`to_finding`](Self::to_finding), which projects into the
/// crate's [`Finding`] — the frame every family shares and every renderer consumes.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Anomaly {
    /// How serious the deviation is.
    pub severity: Severity,
    /// The subsystem it was found in.
    pub category: Category,
    /// Where it sits in the image.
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

    /// The block size is the addressing unit an ext location is stated in.
    fn to_finding(&self, unit: u32) -> Finding {
        Anomaly::to_finding(self, unit)
    }
}

impl Anomaly {
    /// Project this anomaly into the crate's family-agnostic [`Finding`], resolving a
    /// block-addressed location to the byte offset that block sits at under `block_size`.
    ///
    /// The coordinates carry ext's own words for what they address, outermost first —
    /// `group`, then `inode`, then `block` — which is the order a person reads a location
    /// in. A group or an inode number is not converted to an offset, because where each
    /// sits depends on the layout rather than on the number alone, so an anomaly located
    /// only by one of those carries no offset.
    #[must_use]
    pub fn to_finding(&self, block_size: u32) -> Finding {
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
            block,
            group,
            inode,
        } = *location;

        crate::finding::project(
            *severity,
            Family::Ext,
            category.as_str(),
            &[
                ("group", group.map(u64::from)),
                ("inode", inode.map(u64::from)),
                ("block", block),
            ],
            // The block is what addresses bytes. A group or an inode number does not: where
            // each sits depends on the layout rather than on the number alone.
            block,
            block_size,
            detail,
        )
    }
}

/// What is wrong with the checksum of the superblock `sb`, whose record is `raw`, where it has
/// one and it does not hold.
fn superblock_fault(raw: &[u8], sb: &SuperBlock, feature: FeatureSet) -> Option<ReadError> {
    if !feature.has_metadata_csum() {
        return None;
    }
    check_checksum("superblock", 0, sb.checksum, superblock_checksum(raw)).err()
}

/// Hold one checksummed object to the word it stores.
///
/// Every object under `metadata_csum` has its own recipe — which seed, which identity words
/// fold into it, which field participates as zero — and those stay where each object is
/// understood. What is the same for all of them is what happens once a value has been
/// recomputed: the two words are compared, and a disagreement names the object and its index
/// so a caller learns *which* group descriptor or *which* inode is self-inconsistent rather
/// than only that something is. Written once, so no object reports a mismatch differently
/// from the rest and none forgets to report one at all.
fn check_checksum(
    object: &'static str,
    index: u64,
    stored: u32,
    computed: u32,
) -> Result<(), ReadError> {
    if stored == computed {
        return Ok(());
    }
    Err(ReadError::ChecksumMismatch {
        object,
        index,
        stored,
        computed,
    })
}

/// Project a [`ReadError`] to an [`Anomaly`] and stamp it with the inode it was found
/// under, keeping any more specific inode the error already carried. Inode 0 is the null
/// inode, never a real one, so a fault with no known owner carries no inode stamp.
fn anomaly_at_inode(err: &ReadError, ino: u32) -> Anomaly {
    let mut a = err.anomaly();
    if ino != 0 {
        a.location = a.location.or(Location::at_inode(ino));
    }
    a
}

/// Redirect an out-of-range *block* reference to the subsystem whose walk named it.
///
/// The bare projection of an `OutOfRange { what: "block" }` blames the superblock,
/// because a block number alone names no owning structure. A scanner that followed a
/// reference into that block does know the owner and threads it here, so a consumer
/// filtering by category sees the bad block filed under the extent tree, directory,
/// bitmap, or attribute block that pointed at it — not the one object the image
/// demonstrably got right. An error that carries its own subsystem (a parse or checksum
/// failure) keeps it, as does an out-of-range *inode* or *group*, which the inode and
/// group-descriptor subsystems already own.
fn redirect_block_ref(a: &mut Anomaly, err: &ReadError, category: Category) {
    if matches!(err, ReadError::OutOfRange { what: "block", .. }) {
        a.category = category;
    }
}

/// What a map that does not read is a fault of: the extent tree of `inode`, or, for a classic
/// map, the inode itself.
fn map_category(inode: &Inode) -> Category {
    if inode.flags.contains(InodeFlags::EXTENTS) {
        Category::ExtentTree
    } else {
        Category::Inode
    }
}

/// Project an error found while walking `ino`'s block mapping — its extent tree, classic
/// block map, directory blocks, or external attribute block — filing an out-of-range
/// block against `category` and stamping the owning inode. Inode 0 is the null inode,
/// never a real one, so a fault with no known owner carries no inode stamp.
fn anomaly_in_mapping(err: &ReadError, ino: u32, category: Category) -> Anomaly {
    let mut a = anomaly_at_inode(err, ino);
    redirect_block_ref(&mut a, err, category);
    a
}

/// Project an error that leaves names of the directory `records` are in unread, or unsure, saying
/// what it costs.
fn names_missing(err: &ReadError, records: Records<'_>) -> Anomaly {
    let mut anomaly = anomaly_in_mapping(err, records.number, Category::Directory);
    if matches!(err, ReadError::BadRange(_)) {
        anomaly.category = Category::Directory;
    }
    anomaly.location.block = anomaly.location.block.or(records.block);
    anomaly.detail.push_str(crate::walk::NAMES_MISSING);
    records.name(anomaly)
}

/// Project an error found while checking group `g`'s bitmaps, filing an out-of-range
/// bitmap block against `category` — the bitmap subsystem the descriptor named it for —
/// and stamping the owning group. A descriptor that cannot be reached at all is an
/// out-of-range *group*, which the group-descriptor subsystem keeps.
fn anomaly_in_bitmap(err: &ReadError, group: u32, category: Category) -> Anomaly {
    let mut a = err.anomaly();
    redirect_block_ref(&mut a, err, category);
    a.location = a.location.or(Location::at_group(group));
    a
}

/// The on-disk structure a [`ParseError`] is about.
fn parse_structure(err: &ParseError) -> &'static str {
    match err {
        ParseError::TooShort { structure, .. }
        | ParseError::BadMagic { structure, .. }
        | ParseError::InvalidField { structure, .. } => structure,
    }
}

/// The [`Category`] an on-disk structure name belongs to, so a parse failure is filed
/// against the object that actually failed.
fn parse_category(structure: &str) -> Category {
    match structure {
        "Inode" => Category::Inode,
        "GroupDescriptor" => Category::GroupDescriptor,
        "ExtentHeader" | "ExtentNode" => Category::ExtentTree,
        "DirEntry" | "DirEntryTail" => Category::Directory,
        s if s.starts_with("Dx") => Category::Directory,
        s if s.starts_with("Xattr") => Category::Xattr,
        s if s.starts_with("JournalSuperblock") => Category::Journal,
        "OrphanBlockTail" => Category::Orphan,
        _ => Category::Superblock,
    }
}

/// The read-only state one inode's extent scan threads through its recursion: which
/// inode it is under, the tree's checksum seed, and whether checksums are on.
struct ExtentScanCtx {
    ino: u32,
    seed: u32,
    has_csum: bool,
}

/// Where an external extent node's checksum tail sits, taken from the node's own
/// declared capacity (`eh_max`), not from the block size. The tail follows the header and
/// every entry slot the node declares room for, so a node that does not fill its block is
/// read where its declared entries end (observed: `e2fsck` accepts a node declaring room for
/// one entry fewer than its block holds with its checksum there, and faults it with the
/// checksum in the block's last word). A capacity too large for the block is malformed; the
/// block-filling offset is used then, which stays in bounds and reads back as a
/// mismatch, so a crafted `eh_max` can neither move the tail out of the block nor pass
/// verification.
fn extent_tail_offset(node: &[u8], node_bytes: usize) -> usize {
    if node.len() >= EXTENT_ENTRY_SIZE {
        let eh_max = usize::from(get_u16(node, 4));
        let tail = EXTENT_ENTRY_SIZE * (eh_max + 1);
        if tail + EXTENT_TAIL_LEN <= node.len() {
            return tail;
        }
    }
    tail_offset(node_bytes)
}

/// A failure reading an image.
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
    /// A structure failed to parse.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// A block or inode reference pointed outside the image.
    #[error("reference to {what} {index} is out of range")]
    #[non_exhaustive]
    OutOfRange {
        /// What was referenced (a block or an inode).
        what: &'static str,
        /// The offending index.
        index: u64,
    },
    /// The filesystem records more blocks than its source holds from where it begins: an
    /// image cut short, or a filesystem longer than the region it was opened in.
    ///
    /// It is [`Severity::Structural`]: the blocks past the source's end are blocks the
    /// filesystem counts on and does not have. A scan reports it, a strict open refuses it, and
    /// a lenient open keeps it as a deviation and reads every block the source does hold as it
    /// is; a read that reaches past the end is [`OutOfRange`](Self::OutOfRange) there.
    #[error("the filesystem records {blocks} blocks and its source holds {held}")]
    #[non_exhaustive]
    SourceTooShort {
        /// The blocks the superblock records, `s_blocks_count`.
        blocks: u64,
        /// The whole blocks the source holds from where the filesystem begins.
        held: u64,
    },
    /// An inode number was zero or beyond the filesystem's inode count.
    #[error("inode {inode} does not exist")]
    #[non_exhaustive]
    NoSuchInode {
        /// The inode number that does not exist.
        inode: u32,
    },
    /// An extent tree was deeper than the reader follows, or malformed.
    #[error("extent tree is too deep or malformed")]
    BadExtentTree,
    /// A directory block or its hash-tree index was malformed: a zero-length record,
    /// an entry running past the block, or a tree deeper than the reader follows.
    #[error("directory structure is malformed")]
    BadDirectory,
    /// A directory entry names an inode number the filesystem does not have. Zero is the
    /// unused slot and names nothing, so this is a *nonzero* number past
    /// `s_inodes_count`: a reference to an inode that cannot exist, which is the
    /// corruption `e2fsck` reports as "Entry 'g' in / (2) has invalid inode #" (observed).
    ///
    /// The entry's own name is not carried. It is bytes the image chose, and a fault
    /// about a reference is located by the directory holding it rather than by a name a
    /// consumer would render.
    #[error("a directory entry names inode {inode}, which the filesystem does not have")]
    #[non_exhaustive]
    DirEntryNoSuchInode {
        /// The inode number the entry names.
        inode: u32,
    },
    /// A directory entry names an inode the format keeps for itself: one below the first an
    /// ordinary file takes, and not the root.
    ///
    /// Those inodes hold the filesystem's own structures, its journal and the blocks it sets
    /// aside to grow into among them, and no name in the tree leads to one. The pinned
    /// `e2fsck` calls the entry's inode number invalid, as it does one past the last inode
    /// (observed).
    #[error("a directory entry names inode {inode}, which the filesystem keeps for itself")]
    #[non_exhaustive]
    DirEntryReservedInode {
        /// The inode number the entry names.
        inode: u32,
    },
    /// A group's descriptor and the group disagree about how much of it is in use: how many of
    /// its blocks or its inodes the bitmap marks free, or how many of its inodes are
    /// directories.
    ///
    /// The bitmap is what a driver allocates from and the count is what it is told is left, so
    /// where they differ one of them is wrong about what is in use. A bitmap that marks free
    /// what files hold is one a driver writes over them from. The pinned `e2fsck` corrects
    /// either (observed).
    #[error("group {group} records {recorded} {what} and holds {counted}")]
    #[non_exhaustive]
    GroupCount {
        /// The group.
        group: u32,
        /// What is counted: `free blocks`, `free clusters`, `free inodes`, `unused inodes` or
        /// `directories`.
        what: &'static str,
        /// The count its descriptor records.
        recorded: u32,
        /// The count its bitmap or its inodes make.
        counted: u32,
    },
    /// A bitmap marks free a block the filesystem keeps its own structures in, or an inode the
    /// format keeps for itself, so a driver allocating from it writes over either.
    #[error("the {what} bitmap marks {what} {index} free, which the filesystem keeps for itself")]
    #[non_exhaustive]
    StructureMarkedFree {
        /// `block` or `inode`.
        what: &'static str,
        /// The first one marked free.
        index: u64,
    },
    /// A bitmap does not mark the bits past the last block or inode its group has, so a driver
    /// may allocate one that is not there. The pinned `e2fsck` sets them (observed).
    #[error(
        "the {what} bitmap of group {group} does not mark the bits past the group's last {what}"
    )]
    #[non_exhaustive]
    BitmapPadding {
        /// The group.
        group: u32,
        /// `block` or `inode`.
        what: &'static str,
    },
    /// Two of the filesystem's own structures are placed over each other: a superblock or a
    /// descriptor table, a bitmap, or an inode table.
    #[error("two of the filesystem's own structures are placed at block {block}")]
    #[non_exhaustive]
    StructuresOverlap {
        /// The first block of the two that the other holds as well.
        block: u64,
    },
    /// An inode maps a block the filesystem keeps its own structures in, so what reads as the
    /// file's data is a superblock, a descriptor table, a bitmap or an inode table, and a write
    /// to the file is a write to that.
    #[error("block {block} is mapped as a file's and holds the filesystem's own structures")]
    #[non_exhaustive]
    StructureMapped {
        /// The first block mapped that is the filesystem's.
        block: u64,
    },
    /// An inode holds a value in a field that means nothing there: the upper half of a size, a
    /// block count or a block number that the inode's kind or the feature words do not give it,
    /// the address of a fragment, which no filesystem keeps, or the time of a deletion on an
    /// inode in use.
    ///
    /// No read follows one: a high half is joined to its field where a feature says it is one.
    /// The pinned `e2fsck` sets each to zero (observed), so one that is not is a record of
    /// something else, or of damage.
    #[error("inode {inode} holds {value:#x} in {field}, which means nothing there")]
    #[non_exhaustive]
    MeaninglessField {
        /// The inode.
        inode: u32,
        /// The field, by the format's name for it.
        field: &'static str,
        /// What it holds.
        value: u32,
    },
    /// An inode carries a flag whose feature the filesystem does not have: encrypted content,
    /// content kept inline, or a directory whose names compare without case. The flag decides
    /// how the inode's content is read, so the inode and the superblock disagree about what it
    /// holds. The pinned `e2fsck` clears each (observed).
    #[error("inode {inode} carries the {flag} flag on a filesystem without the feature")]
    #[non_exhaustive]
    FlagWithoutFeature {
        /// The inode.
        inode: u32,
        /// The flag, by its feature's name.
        flag: &'static str,
    },
    /// An inode is in use and no directory entry names it, so what it holds is in the
    /// filesystem and in no tree a read of the filesystem walks.
    ///
    /// That is what an entry damaged into naming another inode leaves behind, where each of the
    /// two still reads. A file deleted while it was open is one a mount is still to finish with,
    /// and a filesystem recording any is not held to this for an inode of no links. The pinned
    /// `e2fsck` puts the inode in `/lost+found` (observed).
    #[error("inode {inode} is in use and no directory entry names it")]
    #[non_exhaustive]
    UnreachedInode {
        /// The inode.
        inode: u32,
    },
    /// An inode's link count is not the number of directory entries that name it, its own `.`
    /// and its subdirectories' `..` among them for a directory.
    ///
    /// A driver frees an inode when its count reaches zero, so a count short of the entries is
    /// a file that goes while a name still leads to it. A directory of more subdirectories than
    /// the field holds records one, where the filesystem has `dir_nlink` (documented).
    #[error("inode {inode} records {recorded} links and {found} directory entries name it")]
    #[non_exhaustive]
    LinkCount {
        /// The inode.
        inode: u32,
        /// The count it records.
        recorded: u16,
        /// The entries that name it.
        found: u32,
    },
    /// An inode's count of the space it takes is not what it holds: the blocks its map names, the
    /// ones the map itself is kept in, its attribute block, and the values its attributes keep in
    /// inodes of their own, each value rounded up to whole blocks.
    ///
    /// Under `bigalloc` what is counted is the clusters those are in, a block of the map and an
    /// attribute block taking one each. The pinned `e2fsck` holds each inode to the same count
    /// (observed for each of these, for an unwritten extent, and for the journal, the resize
    /// inode and a quota's). A driver takes the count off the free space as it deletes the file,
    /// and `stat` reports it.
    #[error("inode {inode} records {recorded} sectors of 512 bytes and holds {found}")]
    #[non_exhaustive]
    BlockCount {
        /// The inode.
        inode: u32,
        /// The count it records, in sectors of 512 bytes.
        recorded: u64,
        /// The sectors of what it holds.
        found: u64,
    },
    /// An attribute block's count of the inodes sharing it is not the number that name it.
    ///
    /// A driver frees the block when its count reaches zero, so a count short of the inodes is
    /// a set of attributes that goes while a file still has it.
    #[error("attribute block {block} records {recorded} inodes sharing it and {found} name it")]
    #[non_exhaustive]
    AttributeBlockCount {
        /// The block.
        block: u64,
        /// The count it records.
        recorded: u32,
        /// The inodes in use that name it.
        found: u32,
    },
    /// A directory's hash index is not one the format describes, so a lookup through it finds
    /// nothing it can follow.
    ///
    /// The directory's blocks hold every name whatever the index says, so this reader finds
    /// each by reading them, and what a driver that trusts the index finds is another matter.
    /// The pinned `e2fsck` rebuilds one (observed for each fault named).
    #[error("the directory's index {fault}")]
    #[non_exhaustive]
    BadDirectoryIndex {
        /// What is wrong with it.
        fault: &'static str,
    },
    /// The superblock records that names hash as signed bytes and that they hash as unsigned
    /// ones.
    ///
    /// A name of ASCII hashes the same either way, and any other is looked for where one of the
    /// two puts it. This reader takes the filesystem as hashing unsigned, as the pinned
    /// `e2fsck` does (observed), so a lookup finds what that tool holds the index to.
    #[error("the superblock says directory names hash as signed bytes and as unsigned ones")]
    HashSignednessContradicted,
    /// A directory entry records a file type that is not its inode's, on a filesystem whose
    /// entries record one.
    ///
    /// The inode is what a read follows, so the node is read for what it is. The pinned
    /// `e2fsck` corrects the byte, whether it holds another type or none the format defines,
    /// and takes the zero that says the type is not recorded (observed).
    #[error(
        "a directory entry records file type {recorded} for inode {inode}, which is not what the \
         inode is"
    )]
    #[non_exhaustive]
    DirEntryType {
        /// The inode number the entry names.
        inode: u32,
        /// The type byte the entry records.
        recorded: u8,
    },
    /// A directory entry names an inode the inode bitmap marks free.
    ///
    /// The entry and the bitmap disagree about whether the inode exists, which the pinned
    /// `e2fsck` reports and repairs (observed). A read follows the entry to whatever the
    /// inode's slot holds, so a scan is what names the disagreement.
    #[error("a directory entry names inode {inode}, which the inode bitmap marks free")]
    #[non_exhaustive]
    DirEntryUnusedInode {
        /// The inode number the entry names.
        inode: u32,
    },
    /// An inode in use records a file type that names none: its mode's type bits are not
    /// those of a regular file, a directory, a symbolic link, a device, a FIFO or a socket.
    /// An inode-table slot that was overwritten or never written reads this way.
    #[error("inode {inode} records file type {file_type:#o}, which names no file type")]
    #[non_exhaustive]
    BadInodeType {
        /// The inode.
        inode: u32,
        /// The type bits of its mode.
        file_type: u16,
    },
    /// The root inode is not a directory, so the filesystem has no tree to resolve a path
    /// in.
    #[error("the root inode records file type {file_type:#o}, which is not a directory")]
    #[non_exhaustive]
    RootNotADirectory {
        /// The type bits of its mode.
        file_type: u16,
    },
    /// A directory entry carries a name a real ext4 filesystem could not hold: an empty
    /// one, or one containing a path separator or a NUL. A filename holds neither of the last
    /// two (POSIX.1-2017, XBD 3.170) and the pinned `e2fsck` faults an entry holding either
    /// (observed), so an image holding one was crafted or corrupted. `.` and `..` are not among them — an ext4 directory holds both, and a
    /// listing without them would not be the directory.
    ///
    /// The name itself is not carried, for the same reason
    /// [`DirEntryNoSuchInode`](Self::DirEntryNoSuchInode) does not carry one: it is bytes
    /// the image chose, and rendering them is what the escaping rules exist to control.
    /// The inode the entry names identifies it within its directory without echoing
    /// anything the image wrote.
    #[error("a directory entry naming inode {inode} has a name no directory can hold")]
    #[non_exhaustive]
    HostileName {
        /// The inode number the offending entry names.
        inode: u32,
    },
    /// A hash-indexed directory holds an entry in a block its index does not lead to at all,
    /// so a lookup through the index does not find it, where a listing does. It carries the
    /// inode the entry names, as [`IndexMisplacesName`](Self::IndexMisplacesName) does.
    #[error(
        "a directory entry naming inode {inode} sits in a block the index does not lead to, \
         so a lookup through the index misses it"
    )]
    #[non_exhaustive]
    IndexOmitsBlock {
        /// The inode number an entry of the block names.
        inode: u32,
    },
    /// A hash-indexed directory holds an entry in a leaf its name's hash does not lead to, so
    /// a lookup through the index does not find it. Like
    /// [`HostileName`](Self::HostileName), it carries the inode the entry names rather than
    /// the name.
    #[error(
        "a directory entry naming inode {inode} sits in a leaf its hash does not lead to, so \
         a lookup through the index misses it"
    )]
    #[non_exhaustive]
    IndexMisplacesName {
        /// The inode number the misplaced entry names.
        inode: u32,
    },
    /// A directory holds two entries under one name. A lookup finds one of them, and a
    /// listing shows both, so the directory disagrees with itself about what the name is.
    /// Like [`HostileName`](Self::HostileName), it carries the inode the second entry names
    /// rather than the name.
    #[error("a directory entry naming inode {inode} repeats a name its directory already holds")]
    #[non_exhaustive]
    RepeatedName {
        /// The inode number the second entry names.
        inode: u32,
    },
    /// A directory's `.` or `..` entry is missing or is not the first or second it holds, or a
    /// dot entry sits where the format puts none.
    ///
    /// The format opens a directory's first block with the two, in that order, and puts
    /// neither anywhere else; an inline directory holds neither at all (documented). The pinned
    /// `e2fsck` refuses each departure (observed). A dot entry anywhere else is still no entry
    /// of the directory: every listing leaves the two out by their names, so the inode it names
    /// is one the directory does not show.
    #[error("{fault}")]
    #[non_exhaustive]
    BadDotEntry {
        /// What is wrong with it.
        fault: &'static str,
    },
    /// A directory's `.` entry names an inode other than the directory's own, or its `..` one
    /// other than the directory that names it: the entry and the tree it sits in disagree
    /// about where the directory is. An inline directory records its parent's number in place
    /// of a `..`, which is held to the same.
    #[error("the `{name}` entry names inode {found} where the format requires {expected}")]
    #[non_exhaustive]
    DotEntryTarget {
        /// `.` or `..`.
        name: &'static str,
        /// The inode the entry names.
        found: u32,
        /// The inode the format requires it to name.
        expected: u32,
    },
    /// A symbolic link's target is not a path: it is empty, or the first NUL in what the link
    /// keeps its target in is not where the inode's size says the target ends.
    ///
    /// The format keeps a target in the inode or in one block, as its bytes with a NUL after
    /// them, and its length as the inode's size. The pinned `e2fsck` calls a link invalid where
    /// the two disagree, in either place, and where the target is empty (observed). No path
    /// holds a NUL, so whoever takes the longer of the two has a target no host creates.
    #[error("inode {inode} is a symbolic link whose target {fault}")]
    #[non_exhaustive]
    BadLinkTarget {
        /// The link, where the read knows its number: zero for an inode no reader loaded.
        inode: u32,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// An inode's size and the blocks it maps disagree about how much it holds.
    ///
    /// A directory is whole blocks, every one of them mapped, so its size and its map each
    /// say how many it has. The pinned `e2fsck` holds the size to the end of the last block
    /// mapped, and allocates a block for each one before it that maps to none (observed). A
    /// listing taken to the size alone would leave out the entries of every block past it.
    ///
    /// A regular file's size may end anywhere, and a block it covers may be a hole. What it
    /// cannot do is leave out a block holding data, or pass the end of what the file's map
    /// reaches. The pinned `e2fsck` allows one block beginning exactly at the size, and none
    /// beginning past it (observed).
    #[error("a size of {size} bytes {fault}")]
    #[non_exhaustive]
    SizeDisagreesWithMap {
        /// The size the inode records.
        size: u64,
        /// How the blocks it maps disagree with it.
        fault: &'static str,
    },
    /// A directory entry names a directory the tree already reaches by another name, or one
    /// of its own ancestors. An ext directory has one name and one parent, so the tree
    /// contradicts itself. A walk never descends into such a directory twice; a strict read
    /// refuses the tree for it, and a lenient one passes the repeat over. Like
    /// [`HostileName`](Self::HostileName), it carries the inode rather than a name.
    #[error(
        "a directory entry names directory inode {inode}, which the tree reaches by another \
         name as well"
    )]
    #[non_exhaustive]
    RepeatedDirectory {
        /// The directory inode named twice.
        inode: u32,
    },
    /// A block of an inode's mapping — an extent tree node, or an indirect block of a block
    /// map — is one another mapping already names, or one this map names twice. A mapping
    /// block belongs to one place in one inode's map, so the two disagree about what the
    /// block holds. A scan follows the block from the first place that names it and reports
    /// each later one.
    #[error("block {block} is named as a mapping block by more than one place in the inode maps")]
    #[non_exhaustive]
    MappingBlockShared {
        /// The block named again.
        block: u64,
    },
    /// The directories name more blocks between them than the filesystem holds, so a block
    /// belongs to more than one directory, or to more than one place in one. Directory inode
    /// `inode` is where the sum passes the filesystem's blocks. No block belongs to two
    /// directories, so on a sound filesystem the sum cannot. A
    /// scan reports it once, walks that directory's content, and walks the content of no
    /// directory after it. A walk of the tree is refused there, under either policy.
    #[error(
        "the directories up to inode {inode} claim more blocks than the filesystem holds, so \
         directories share their blocks"
    )]
    #[non_exhaustive]
    DirectoryBlocksShared {
        /// The directory inode at which the claim passes the filesystem's blocks.
        inode: u32,
    },
    /// Inode `inode` is in use — a directory entry names it, or it is the root — and it
    /// lies in a group whose descriptor marks its inodes uninitialized (`BG_INODE_UNINIT`),
    /// so none of them is in use. A scan examines no inode of such a group, so this is the
    /// evidence that the flag hides inodes the tree holds. `e2fsck` calls the entry's inode a
    /// deleted or unused one (observed).
    #[error("inode {inode} is in use, in a group its descriptor marks as holding no inode in use")]
    #[non_exhaustive]
    InodeInUninitGroup {
        /// The inode number the entry names.
        inode: u32,
    },
    /// Group `group`'s descriptor carries the uninitialized flags `flags`, and the filesystem
    /// has neither `uninit_bg` nor `metadata_csum`, the features that give them a meaning. The
    /// flags are not honoured: the group's bitmaps and inodes are read as on any group. This
    /// is the incoherence `e2fsck` reports as "Group descriptor 0 marked uninitialized without
    /// feature set" (observed).
    #[error(
        "group {group}'s descriptor marks it uninitialized (flags {flags:#06x}) on a filesystem \
         without a feature defining the flag"
    )]
    #[non_exhaustive]
    UninitFlagWithoutFeature {
        /// The group whose descriptor carries the flags.
        group: u32,
        /// The `BG_INODE_UNINIT` and `BG_BLOCK_UNINIT` bits it carries.
        flags: u16,
    },
    /// The filesystem is laid out in a form this reader does not place: `bigalloc` at a
    /// 1024-byte block, where the first data block is block 0 and the descriptor table
    /// follows the superblock in block 2. The superblock is sound; the image is not refused
    /// as malformed.
    #[error("the filesystem uses {layout}, which this reader does not read")]
    #[non_exhaustive]
    UnsupportedLayout {
        /// The layout it uses.
        layout: &'static str,
    },
    /// The journal inode or its jbd2 superblock was malformed.
    #[error("journal structure is malformed")]
    BadJournal,
    /// The filesystem needs recovery and its journal uses something this reader does not
    /// replay: an external journal, the first version of the journal superblock or of the commit
    /// checksum, asynchronous or fast commits, or a log longer than it follows.
    #[error("the journal needs recovery and uses {feature}, which this reader does not replay")]
    #[non_exhaustive]
    JournalUnsupported {
        /// What the journal uses.
        feature: &'static str,
    },
    /// The journal's log does not describe one: a field of the journal superblock outside the
    /// journal, feature words that contradict each other or name a feature the format does not
    /// define, a record that runs past its block, or a copy of a block past the filesystem.
    #[error("the journal's log is malformed at log block {log_block}: {detail}")]
    #[non_exhaustive]
    JournalMalformed {
        /// The block of the log, counted from the journal's own first block, where it is.
        log_block: u32,
        /// What is wrong there.
        detail: &'static str,
    },
    /// The journal holds transactions, and the superblock does not ask for recovery: the
    /// journal superblock's log start is set while `needs_recovery` is clear. The home blocks
    /// are read as they stand, and the log may hold later copies of them. The pinned `e2fsck`
    /// reports this state and offers to run the journal (observed); a primary superblock
    /// restored from a backup taken while the filesystem was clean is one way to it.
    #[error(
        "the journal holds transactions from log block {start}, and the superblock does not \
         ask for recovery, so the blocks they rewrite are read as their homes hold them"
    )]
    #[non_exhaustive]
    JournalHoldsTransactions {
        /// The log block the journal superblock says the log starts at.
        start: u32,
    },
    /// The filesystem was opened by a copy of its superblock, and its journal does not read, so
    /// nothing says whether the journal holds writes that have not reached their homes. A copy
    /// does not record that a filesystem needs recovery, and the journal is what would.
    #[error("whether the journal holds writes that are not in their place is unknown: {fault}")]
    #[non_exhaustive]
    JournalUnread {
        /// What the journal did not read for.
        fault: Box<ReadError>,
    },
    /// The byte [`OpenOptions::superblock`] names holds no copy of the superblock of a
    /// filesystem that begins where this one is said to.
    #[error("no copy of the filesystem's superblock is at byte {offset}: {detail}")]
    #[non_exhaustive]
    NoSuperblockCopy {
        /// The byte named, from the filesystem's first.
        offset: u64,
        /// What is there instead.
        detail: String,
    },
    /// The filesystem is read by a copy of its superblock and not by its first, as
    /// [`OpenOptions::superblock`] asked. A scan reports it. See [`SuperblockCopy`].
    #[error(
        "the filesystem is read by the superblock copy at byte {offset}, in block group {group}, \
         and not by its first superblock"
    )]
    #[non_exhaustive]
    ReadByCopy {
        /// The byte the copy is at, from the filesystem's first.
        offset: u64,
        /// The block group that holds it.
        group: u32,
    },
    /// A copy of a block that recovery would apply fails its checksum, so recovery skips it
    /// and the block keeps the copy before it.
    #[error(
        "the journal's copy of block {block} in transaction {sequence} fails its checksum: \
         stored {stored:#010x}, computed {computed:#010x}"
    )]
    #[non_exhaustive]
    JournalCopyChecksum {
        /// The filesystem block the copy would have rewritten.
        block: u64,
        /// The transaction the copy was logged in.
        sequence: u32,
        /// The checksum its tag records.
        stored: u32,
        /// The checksum its bytes compute to.
        computed: u32,
    },
    /// The orphan file was malformed: the feature is set but no inode holds the file, the
    /// file claims more blocks than the filesystem has (it is a fixed array of entry
    /// blocks, so it is never sparse), or one of its blocks does not end in the orphan
    /// magic word.
    #[error("orphan file structure is malformed")]
    BadOrphanFile,
    /// The filesystem was not cleanly unmounted: a driver had it mounted and did not put it
    /// down. A Linux kernel records this one of two ways, both observed: a filesystem with a
    /// journal carries `needs_recovery`, and one without has the clean bit of its state
    /// cleared. Either way it is one fact, and it is reported once.
    ///
    /// The filesystem is well-formed either way — the record is the format working rather
    /// than failing — so it is [`Severity::Cosmetic`] and a strict read is unaffected by it. A
    /// journal needing recovery is replayed as the filesystem opens, whatever this says. A
    /// read that leaves it unreplayed reports [`NeedsRecovery`](Self::NeedsRecovery) in its
    /// place.
    #[error("{}", crate::finding::NOT_CLEANLY_UNMOUNTED)]
    NotCleanlyUnmounted,
    /// The filesystem needs recovery, and the read was opened under
    /// [`JournalRecovery::AsOnDisk`], so its journal's committed transactions are not applied.
    ///
    /// What the read hands back is each block as its home holds it, short of the writes the
    /// journal holds, and the home blocks may not agree with one another until those are
    /// applied. A strict open refuses that. A lenient one reads it, and a scan reports it at
    /// [`Severity::Conformance`], as the one record of the unclean shutdown: the trees are
    /// what a driver left and no damage, and they are less than the filesystem holds.
    #[error(
        "the filesystem needs recovery, and its journal is not replayed: what is read here is \
         each block as its home holds it, without the committed transactions its journal holds"
    )]
    NeedsRecovery,
    /// A driver found errors in the filesystem's structures and recorded that it had, in
    /// the superblock's state. The record stays until a check repairs the filesystem.
    ///
    /// What it says is that a driver met a fault, not where: the fault itself, if it is still
    /// there, is reported at its own severity by the rest of a scan. The record is the format
    /// working, so it is [`Severity::Cosmetic`].
    #[error("a driver recorded that it found errors in this filesystem")]
    ErrorsDetected,
    /// The journal records the error a driver stopped it for. A driver that meets a failure it
    /// cannot write past records it here, where the next mount finds it.
    ///
    /// It says what [`ErrorsDetected`](Self::ErrorsDetected) does, in the journal's own record:
    /// a Linux kernel that mounts the filesystem moves it to the superblock's state, and the
    /// pinned `e2fsck` takes the filesystem as one with errors (both observed, at rest and with
    /// a log to recover). So it is [`Severity::Cosmetic`] as that is.
    #[error("the journal records error {code}, which a driver stopped it for")]
    #[non_exhaustive]
    JournalError {
        /// The error, as the record holds it.
        code: i32,
    },
    /// The multiple-mount protection block does not carry the record's magic number, so it
    /// is not the record the superblock names.
    #[error(
        "block {block}, which the superblock names for multiple-mount protection, holds no record of it"
    )]
    #[non_exhaustive]
    BadMmpBlock {
        /// The block the superblock names.
        block: u64,
    },
    /// The multiple-mount protection block records a sequence other than the one a filesystem
    /// no host has open records: a host had the filesystem open when the image was taken or
    /// did not close it, or a checker was running.
    ///
    /// The record is the format working, a state a host leaves behind, so it is
    /// [`Severity::Cosmetic`] and a strict read is unaffected by it.
    #[error("the multiple-mount protection block records sequence {sequence:#010x}: {}", mmp_state(*.sequence))]
    #[non_exhaustive]
    MmpInUse {
        /// The sequence the block records.
        sequence: u32,
    },
    /// The superblock advertises an `incompat` feature this reader does not interpret —
    /// an unknown extension, or one ext4 defines and this reader does not follow, such as
    /// `dirdata`. Such a feature may change the on-disk format
    /// in ways that make unaware access unsafe, so a strict read refuses it at open. The
    /// anomaly this projects to names the features; the bare error carries the bits.
    #[error(
        "unsupported incompatible feature bits {bits:#010x}: the reader cannot be certain \
         it interprets the on-disk format correctly"
    )]
    #[non_exhaustive]
    UnsupportedIncompat {
        /// The unsupported `incompat` bits: the feature word with every bit this reader
        /// interprets cleared.
        bits: u32,
    },
    /// An inline inode's content does not hold together: it has no `system.data` attribute,
    /// whose presence the format requires of every inline inode, or one naming an inode of its
    /// own, or a size past what its block area and that attribute hold.
    #[error("an inline inode's content: {fault}")]
    #[non_exhaustive]
    BadInlineData {
        /// What is wrong with it.
        fault: &'static str,
    },
    /// An attribute names inode `inode` as the one keeping its value, and that inode is not
    /// one: the filesystem lacks `ea_inode`, the value declared is longer than the 64 KiB an
    /// attribute value may be, the inode is not one the filesystem has, it does not carry the
    /// flag that says it holds a value, it holds another length than the entry declares, or
    /// its data does not read.
    #[error("the inode {inode} an attribute keeps its value in: {fault}")]
    #[non_exhaustive]
    BadValueInode {
        /// The inode the entry names.
        inode: u32,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// An attribute entry stores its name under name index 0, the index of no namespace.
    ///
    /// The attribute reads back under the name it stores. The pinned `e2fsck` reports an
    /// attribute block holding such an entry as corrupt (observed), and every name this
    /// crate writes carries a namespace index, so a scan names the entry.
    #[error(
        "the attribute {} is stored under no namespace index",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    XattrNameWithoutNamespace {
        /// The name as stored.
        name: Vec<u8>,
    },
    /// What was asked for is ciphertext: an encrypted file's data, an encrypted directory's
    /// names, or an encrypted symbolic link's target.
    ///
    /// The filesystem is sound and the inode is reachable — it lists, resolves, and reports
    /// its attributes like any other — and what it holds is encrypted under a key this
    /// reader is not given. Handing the stored bytes back as the file, the names, or the
    /// target would be handing back the wrong ones, so the read is refused instead.
    #[error("the {node} is encrypted, and what it holds is ciphertext this reader has no key to")]
    #[non_exhaustive]
    Encrypted {
        /// What the inode is: `file`, `directory`, or `symbolic link`.
        node: &'static str,
    },
    /// An inode carries the extent-format flag, but the superblock does not enable the
    /// `extent` feature, so the two disagree about how the inode maps its blocks. This is
    /// the incoherence `e2fsck` reports as "Inode 13 has EXTENTS_FL flag set on filesystem
    /// without extents support" (observed).
    #[error(
        "inode {inode} is in extent format, but the superblock does not enable the \
         extent feature"
    )]
    #[non_exhaustive]
    ExtentFlagWithoutFeature {
        /// The inode carrying the extent-format flag.
        inode: u32,
    },
    /// An inode names an external extended-attribute block (`i_file_acl`), but the
    /// superblock does not enable the `ext_attr` feature, so the feature word says the
    /// filesystem holds no attributes while an inode points at a block of them. This is
    /// the incoherence `e2fsck` reports as "i_file_acl for inode 13 (/f) is 100, should be zero"
    /// (observed).
    #[error(
        "inode {inode} names attribute block {block}, but the superblock does not enable \
         the ext_attr feature"
    )]
    #[non_exhaustive]
    XattrBlockWithoutFeature {
        /// The inode naming the block.
        inode: u32,
        /// The block it names.
        block: u64,
    },
    /// A `system.posix_acl_*` attribute holds bytes that are not a stored ACL.
    ///
    /// The attribute is read back in the form every boundary speaks, so a value that will
    /// not parse has no form to be read back in. Reporting the stored bytes instead would
    /// hand a consumer something it would install as an ACL and the kernel would refuse.
    #[error(
        "the {} attribute is not an ACL: {source}",
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    MalformedAcl {
        /// The attribute's name.
        name: Vec<u8>,
        /// The underlying ACL error.
        #[source]
        source: crate::acl::AclError,
    },
    /// A regular file is [`LARGE_FILE_MIN_SIZE`] or
    /// larger, but the superblock does not enable the `large_file` feature that describes
    /// such a file. This is the incoherence `e2fsck` reports as "Filesystem contains large
    /// files, but lacks LARGE_FILE flag in superblock" (observed). The bound is on regular files
    /// alone: a directory of any size leaves the feature unneeded.
    #[error(
        "inode {inode} is a {size}-byte regular file, but the superblock does not enable \
         the large_file feature"
    )]
    #[non_exhaustive]
    LargeFileWithoutFeature {
        /// The inode holding the file.
        inode: u32,
        /// Its size in bytes.
        size: u64,
    },
    /// A directory carries the hash-index flag, but the superblock does not enable the
    /// `dir_index` feature that permits one. This is the incoherence `e2fsck` reports as
    /// "inode N has INDEX_FL flag set on filesystem without htree support".
    #[error(
        "inode {inode} is marked hash-indexed, but the superblock does not enable the \
         dir_index feature"
    )]
    #[non_exhaustive]
    IndexFlagWithoutFeature {
        /// The directory inode carrying the hash-index flag.
        inode: u32,
    },
    /// An inode that is not a directory carries the hash-index flag, which describes how a
    /// directory's blocks are organized and means nothing on anything else. This is the
    /// incoherence `e2fsck` reports as "inode N has INDEX_FL flag set but is not a
    /// directory".
    ///
    /// It is a separate fault from [`IndexFlagWithoutFeature`](Self::IndexFlagWithoutFeature),
    /// which is a directory whose flag the superblock's feature words deny. An inode can
    /// carry both faults, and each names a different thing to fix.
    #[error("inode {inode} is marked hash-indexed, but it is not a directory")]
    #[non_exhaustive]
    IndexFlagOnNonDirectory {
        /// The inode carrying the hash-index flag.
        inode: u32,
    },
    /// A group descriptor places a bitmap or inode table outside the group it belongs to
    /// on a filesystem without `flex_bg`, where each group's metadata must lie within it.
    /// This is the corruption `e2fsck` reports as "block bitmap for group N is not in
    /// group".
    #[error("{what} for group {group} lies at block {block}, outside the group")]
    #[non_exhaustive]
    MetadataOutsideGroup {
        /// The metadata that is out of place (`block bitmap`, `inode bitmap`, or `inode
        /// table`).
        what: &'static str,
        /// The group whose descriptor named it.
        group: u32,
        /// The block it was placed at.
        block: u64,
    },
    /// A path named no entry in the filesystem.
    #[error("no such path: {}", crate::escape::printable(path))]
    #[non_exhaustive]
    NotFound {
        /// The path that named no entry.
        path: Vec<u8>,
    },
    /// A directory's entries were asked of an inode that is not a directory, which has
    /// none.
    #[error("the inode is not a directory, and has no entries to read")]
    InodeNotADirectory,
    /// A path used something that is not a directory as one.
    #[error("not a directory: {}", crate::escape::printable(path))]
    #[non_exhaustive]
    NotADirectory {
        /// The path whose component is not a directory.
        path: Vec<u8>,
    },
    /// Resolving a path followed more symbolic links than the reader will, which a cycle
    /// (`a -> b -> a`) and a chain long enough to be a denial of service both produce.
    #[error(
        "too many symbolic links resolving: {}",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    SymlinkLoop {
        /// The path whose resolution ran out of link budget.
        path: Vec<u8>,
    },
    /// A walk reached a name whose path is longer than the longest a walk builds, 4,096
    /// bytes, which is Linux's `PATH_MAX`.
    ///
    /// Nothing in the format bounds how deep a tree nests, and the walk's entry cap counts
    /// *names* rather than the bytes their paths occupy — so a tree of directories each
    /// holding one entry naming the next stays under every count while its paths grow by a
    /// component each and cost the walk their sum. A walk hands out every name's whole path,
    /// so it holds each to this bound.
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
    /// A tree holds more names than a walk is bounded to gather.
    ///
    /// The bound is the smaller of [`Limits::max_walk_entries`] and the number of names
    /// the source has room to describe. A well-formed filesystem never reaches the second,
    /// so this names either a caller's own cap or an image whose directories share blocks
    /// to describe more names than they hold.
    #[error("the tree holds more than {limit} names, the bound this walk is held to")]
    #[non_exhaustive]
    WalkTooLarge {
        /// The bound that was reached.
        limit: usize,
    },
    /// A whole-file read was asked for a file larger than [`Limits::max_file_bytes`], the
    /// cap the caller set on it.
    ///
    /// The bound is usually the caller's alone — no structural bound exists behind it for a
    /// regular file, since a legitimate all-hole one and a crafted `i_size` are the same
    /// shape from the outside. A symbolic link is the exception: no path is longer than
    /// `PATH_MAX`, so [`read_symlink`](Reader::read_symlink) holds a target to that ceiling
    /// whatever a caller asked for.
    /// Reaching it is an error rather than a short buffer for the same reason
    /// [`WalkTooLarge`](Self::WalkTooLarge) is: a caller extracting a file from a truncated
    /// read would write an incomplete one and see success. To read part of a file
    /// deliberately, use [`Reader::read_into`], which is bounded by the buffer given to it
    /// and reports how much it filled.
    #[error("the file is {size} bytes, more than the {limit}-byte cap this read is held to")]
    #[non_exhaustive]
    FileTooLarge {
        /// The file's logical size, as its inode declares it.
        size: u64,
        /// The cap that was exceeded.
        limit: u64,
    },
    /// A metadata object's stored checksum did not match its recomputed value.
    #[error("{object} {index} checksum mismatch: stored {stored:#010x}, computed {computed:#010x}")]
    #[non_exhaustive]
    ChecksumMismatch {
        /// The kind of object that failed (`superblock`, `group descriptor`, `inode`,
        /// `extent node`, `block bitmap`, `inode bitmap`, `directory block`,
        /// `xattr block`, `orphan block`, `journal superblock`, `journal descriptor`, or
        /// `journal revoke block`).
        object: &'static str,
        /// The object's index (group, inode, or block number; zero for either superblock;
        /// for a journal descriptor or revoke block, its block within the journal).
        index: u64,
        /// The checksum stored on disk.
        stored: u32,
        /// The checksum recomputed from the object's bytes.
        computed: u32,
    },
    /// Bytes the read was to hand back lie in one of the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with. The list says so and not the
    /// filesystem, so the shared surface reports it as
    /// [`TreeError::BadRange`]. Only a strict read refuses them.
    #[error(transparent)]
    BadRange(#[from] crate::BadRangeRead),
}

crate::io::io_error!(ReadError);

impl ReadError {
    /// Whether this is the source failing to be read, which says nothing of the filesystem and
    /// stops a read under either policy. A source that ended is an image cut short, and that is
    /// a fault in it.
    pub(crate) fn is_source(&self) -> bool {
        matches!(self, ReadError::Io { kind, .. } if *kind != std::io::ErrorKind::UnexpectedEof)
    }

    /// Classify this error as a typed [`Anomaly`]: its severity, subsystem, and
    /// location. A strict read fails on the first such anomaly; this projection is
    /// what a lenient read would collect instead.
    #[must_use]
    pub fn anomaly(&self) -> Anomaly {
        let (severity, category, location) = match self {
            ReadError::Io { .. } if self.is_source() => {
                (Severity::Structural, Category::Source, Location::default())
            }
            // The source ended: the image is shorter than what it describes, which is a fault
            // in it, and nothing past that point could be parsed.
            ReadError::Io { .. } => (
                Severity::Structural,
                Category::Superblock,
                Location::default(),
            ),
            ReadError::BadRange(_) => (Severity::Integrity, Category::Data, Location::default()),
            // A parse failure is reported against the object that failed to parse. The
            // structure name each `ParseError` carries is what names it; defaulting to
            // the superblock would file a malformed inode under the one object the
            // image demonstrably got right.
            ReadError::Parse(e) => (
                Severity::Structural,
                parse_category(parse_structure(e)),
                Location::default(),
            ),
            ReadError::OutOfRange { what, index } => {
                let category = if *what == "inode" {
                    Category::Inode
                } else if *what == "group" {
                    Category::GroupDescriptor
                } else {
                    Category::Superblock
                };
                let location = match *what {
                    "block" => Location {
                        block: Some(*index),
                        ..Location::default()
                    },
                    "inode" => Location {
                        inode: Some(*index as u32),
                        ..Location::default()
                    },
                    "group" => Location {
                        group: Some(*index as u32),
                        ..Location::default()
                    },
                    _ => Location::default(),
                };
                (Severity::Structural, category, location)
            }
            ReadError::SourceTooShort { .. } => (
                Severity::Structural,
                Category::Superblock,
                Location::default(),
            ),
            ReadError::NoSuchInode { inode: n } => (
                Severity::Structural,
                Category::Inode,
                Location {
                    inode: Some(*n),
                    ..Location::default()
                },
            ),
            ReadError::BadExtentTree => (
                Severity::Structural,
                Category::ExtentTree,
                Location::default(),
            ),
            ReadError::BadDirectory => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            // A reference to an inode that cannot exist is a fault in the directory that
            // holds it, so the location is stamped with that directory by whichever walk
            // reached the entry — not with the number the entry names, which locates
            // nothing.
            // A name no directory could hold is a fault in the directory holding it, located
            // the same way and by the same callers as the reference fault above.
            ReadError::DirEntryNoSuchInode { .. }
            | ReadError::DirEntryReservedInode { .. }
            | ReadError::DirEntryUnusedInode { .. }
            | ReadError::InodeInUninitGroup { .. }
            | ReadError::HostileName { .. }
            | ReadError::IndexOmitsBlock { .. }
            | ReadError::IndexMisplacesName { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            // An inode whose own record says it is nothing a tree can hold.
            ReadError::BadInodeType { inode, .. } => (
                Severity::Structural,
                Category::Inode,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            ReadError::RootNotADirectory { .. } => (
                Severity::Structural,
                Category::Inode,
                Location {
                    inode: Some(ROOT_INO),
                    ..Location::default()
                },
            ),
            // Directories sharing blocks: located at the directory where the sum passes.
            ReadError::DirectoryBlocksShared { inode } => (
                Severity::Structural,
                Category::Directory,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // Two claims on one mapping block: each parses, and they disagree about whose
            // it is.
            ReadError::MappingBlockShared { block } => (
                Severity::Integrity,
                Category::Inode,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // Two names for one directory: every record parses, and the records disagree
            // about the tree they make.
            ReadError::RepeatedDirectory { inode } => (
                Severity::Integrity,
                Category::Directory,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // Two entries under one name, a dot entry that is not the one the format puts
            // there, or a type that is not the inode's: located at the directory holding them,
            // by the walk that read it.
            ReadError::RepeatedName { .. }
            | ReadError::BadDirectoryIndex { .. }
            | ReadError::DirEntryType { .. }
            | ReadError::BadDotEntry { .. }
            | ReadError::DotEntryTarget { .. } => (
                Severity::Integrity,
                Category::Directory,
                Location::default(),
            ),
            // Two parts of one inode that each parse, located at the inode by whatever
            // read it.
            ReadError::SizeDisagreesWithMap { .. } => {
                (Severity::Integrity, Category::Inode, Location::default())
            }
            ReadError::BadJournal
            | ReadError::JournalUnsupported { .. }
            | ReadError::JournalMalformed { .. } => {
                (Severity::Structural, Category::Journal, Location::default())
            }
            ReadError::JournalCopyChecksum { block, .. } => (
                Severity::Integrity,
                Category::Journal,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // How the filesystem was read, and a copy of a superblock that is not there says
            // nothing of the filesystem that is.
            ReadError::ReadByCopy { .. } | ReadError::NoSuperblockCopy { .. } => (
                Severity::Conformance,
                Category::Superblock,
                Location::default(),
            ),
            ReadError::JournalUnread { .. } => {
                (Severity::Integrity, Category::Journal, Location::default())
            }
            // The flag and the log disagree about whether there is anything to recover.
            ReadError::JournalHoldsTransactions { .. } => {
                (Severity::Integrity, Category::Journal, Location::default())
            }
            ReadError::BadOrphanFile => {
                (Severity::Structural, Category::Orphan, Location::default())
            }
            // A block the superblock names for a record, holding something else.
            ReadError::BadMmpBlock { block } => (
                Severity::Structural,
                Category::Superblock,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // Path resolution failures are about the directory tree, and arise only from
            // a lookup: a whole-image scan resolves no paths.
            // A bound reached is a fact about the walk, not about the image's soundness
            // — a caller's own cap reaches it too — so it is filed as a structural
            // finding about the directory tree it stopped in.
            ReadError::PathTooLong { .. } | ReadError::WalkTooLarge { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            // The same reasoning one object down: a cap the caller set is not a fault in
            // the image, but the read it stopped could not be completed, so it is filed
            // against the inode whose size exceeded it.
            ReadError::FileTooLarge { .. } => {
                (Severity::Structural, Category::Inode, Location::default())
            }
            // A read of ciphertext refused, which is the same kind of stop: the image is
            // sound and the read could not be completed. A scan reads an encrypted inode's
            // structure and never its ciphertext, so it does not report one.
            ReadError::Encrypted { .. } => {
                (Severity::Structural, Category::Inode, Location::default())
            }
            ReadError::NotFound { .. }
            | ReadError::InodeNotADirectory
            | ReadError::NotADirectory { .. }
            | ReadError::SymlinkLoop { .. } => (
                Severity::Structural,
                Category::Directory,
                Location::default(),
            ),
            ReadError::ChecksumMismatch { object, index, .. } => {
                let (category, location) = match *object {
                    "superblock" => (Category::Superblock, Location::default()),
                    "group descriptor" => (
                        Category::GroupDescriptor,
                        Location {
                            group: Some(*index as u32),
                            ..Location::default()
                        },
                    ),
                    "inode" => (
                        Category::Inode,
                        Location {
                            inode: Some(*index as u32),
                            ..Location::default()
                        },
                    ),
                    "extent node" => (
                        Category::ExtentTree,
                        Location {
                            block: Some(*index),
                            ..Location::default()
                        },
                    ),
                    "block bitmap" | "inode bitmap" => (
                        Category::Bitmap,
                        Location {
                            group: Some(*index as u32),
                            ..Location::default()
                        },
                    ),
                    "directory block" => (
                        Category::Directory,
                        Location {
                            block: Some(*index),
                            ..Location::default()
                        },
                    ),
                    "xattr block" => (
                        Category::Xattr,
                        Location {
                            block: Some(*index),
                            ..Location::default()
                        },
                    ),
                    // A log block is counted within the journal, not the filesystem, so
                    // it is no block coordinate; the detail carries it.
                    "journal superblock" | "journal descriptor" | "journal revoke block" => {
                        (Category::Journal, Location::default())
                    }
                    "orphan block" => (
                        Category::Orphan,
                        Location {
                            block: Some(*index),
                            ..Location::default()
                        },
                    ),
                    _ => (Category::Superblock, Location::default()),
                };
                (Severity::Integrity, category, location)
            }
            // A state a driver left behind, read short of the writes it names: what a read
            // answers for falls short of the filesystem, which is not damage.
            ReadError::NeedsRecovery => (
                Severity::Conformance,
                Category::Superblock,
                Location::default(),
            ),
            // A state a driver left behind: the format recording what happened to the
            // filesystem, not a departure from it.
            ReadError::NotCleanlyUnmounted
            | ReadError::ErrorsDetected
            | ReadError::MmpInUse { .. } => (
                Severity::Cosmetic,
                Category::Superblock,
                Location::default(),
            ),
            ReadError::JournalError { .. } => {
                (Severity::Cosmetic, Category::Journal, Location::default())
            }
            // An `incompat` feature the reader does not follow means it cannot vouch for
            // the whole image, so it is structural and filed against the superblock that
            // advertised it.
            ReadError::UnsupportedIncompat { .. } | ReadError::UnsupportedLayout { .. } => (
                Severity::Structural,
                Category::Superblock,
                Location::default(),
            ),
            ReadError::ExtentFlagWithoutFeature { inode }
            | ReadError::FlagWithoutFeature { inode, .. } => (
                Severity::Structural,
                Category::Inode,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // A pointer at a block the feature word denies: the reader cannot be certain
            // what that block holds, so it is structural, and it is the attribute
            // subsystem the pointer claims to belong to.
            ReadError::XattrBlockWithoutFeature { inode, block } => (
                Severity::Structural,
                Category::Xattr,
                Location {
                    inode: Some(*inode),
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // The attribute parsed; its value did not. Nothing downstream can follow it, so
            // it is structural, in the subsystem whose name it was stored under. The inode
            // is stamped by whichever walk reached the attribute, since an on-disk inode
            // does not carry its own number.
            ReadError::MalformedAcl { .. } => {
                (Severity::Structural, Category::Xattr, Location::default())
            }
            // The entry frames and its value reads; the form is one this crate does not
            // write.
            ReadError::XattrNameWithoutNamespace { .. } => {
                (Severity::Conformance, Category::Xattr, Location::default())
            }
            // An inline inode's content, a link's target and an attribute's value inode are
            // each a structure a read follows and cannot here, in the inode or the attribute
            // that names it.
            ReadError::BadInlineData { .. } => {
                (Severity::Structural, Category::Inode, Location::default())
            }
            ReadError::BadLinkTarget { inode, .. } => (
                Severity::Structural,
                Category::Inode,
                Location {
                    inode: (*inode != 0).then_some(*inode),
                    ..Location::default()
                },
            ),
            ReadError::BadValueInode { inode, .. } => (
                Severity::Structural,
                Category::Xattr,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // The tree and the inode disagree about whether the one leads to the other.
            ReadError::UnreachedInode { inode }
            | ReadError::LinkCount { inode, .. }
            | ReadError::BlockCount { inode, .. } => (
                Severity::Integrity,
                Category::Inode,
                Location::at_inode(*inode),
            ),
            ReadError::AttributeBlockCount { block, .. } => (
                Severity::Integrity,
                Category::Xattr,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // Two records of what is in use, each of which reads.
            ReadError::GroupCount { group, what, .. } => (
                Severity::Integrity,
                if *what == "directories" {
                    Category::GroupDescriptor
                } else {
                    Category::Bitmap
                },
                Location::at_group(*group),
            ),
            ReadError::StructureMarkedFree { what, index } => (
                Severity::Integrity,
                Category::Bitmap,
                if *what == "inode" {
                    Location::at_inode(*index as u32)
                } else {
                    Location {
                        block: Some(*index),
                        ..Location::default()
                    }
                },
            ),
            ReadError::BitmapPadding { group, .. } => (
                Severity::Conformance,
                Category::Bitmap,
                Location::at_group(*group),
            ),
            ReadError::StructuresOverlap { block } => (
                Severity::Structural,
                Category::GroupDescriptor,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // Located at the inode that maps the block, by the walk of its map.
            ReadError::StructureMapped { block } => (
                Severity::Integrity,
                Category::Inode,
                Location {
                    block: Some(*block),
                    ..Location::default()
                },
            ),
            // Two bits where one says it: the read follows the one a checker does.
            ReadError::HashSignednessContradicted => (
                Severity::Conformance,
                Category::Superblock,
                Location::default(),
            ),
            // The size and the index are read correctly either way; what is missing is the
            // feature word that should advertise them. Both are conformance deviations —
            // valid ext4 as bytes, not as a self-consistent filesystem.
            ReadError::LargeFileWithoutFeature { inode, .. } => (
                Severity::Conformance,
                Category::Inode,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // A flag the features do not define, which is not honoured: two fields disagree,
            // and the read is the same either way.
            ReadError::UninitFlagWithoutFeature { group, .. } => (
                Severity::Conformance,
                Category::GroupDescriptor,
                Location {
                    group: Some(*group),
                    ..Location::default()
                },
            ),
            ReadError::MeaninglessField { inode, .. } => (
                Severity::Conformance,
                Category::Inode,
                Location::at_inode(*inode),
            ),
            ReadError::IndexFlagWithoutFeature { inode } => (
                Severity::Conformance,
                Category::Directory,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            // The flag on a non-directory is a fact about that inode, not about any
            // directory tree, so it is filed against the inode.
            ReadError::IndexFlagOnNonDirectory { inode } => (
                Severity::Conformance,
                Category::Inode,
                Location {
                    inode: Some(*inode),
                    ..Location::default()
                },
            ),
            ReadError::MetadataOutsideGroup {
                what, group, block, ..
            } => {
                // A bitmap out of place is the bitmap subsystem's; a misplaced inode table
                // is the group descriptor's, which is what positions it.
                let category = if what.ends_with("bitmap") {
                    Category::Bitmap
                } else {
                    Category::GroupDescriptor
                };
                (
                    Severity::Structural,
                    category,
                    Location {
                        group: Some(*group),
                        block: Some(*block),
                        ..Location::default()
                    },
                )
            }
        };
        // The unsupported-feature anomaly names the features it found; every other
        // anomaly's detail is its own message.
        let detail = match self {
            ReadError::UnsupportedIncompat { bits } => describe_unsupported_incompat(*bits),
            _ => self.to_string(),
        };
        Anomaly {
            severity,
            category,
            location,
            detail,
        }
    }
}

/// What a whole-image [`scan`](Reader::scan) found, in ext's own taxonomy.
///
/// This is the crate's [`ScanReport`](crate::ScanReport) over ext's [`Anomaly`]: an anomaly
/// names the subsystem as a [`Category`] value and its place as a [`Location`] of group,
/// inode, and block, which is what a consumer reasoning about an ext filesystem wants. The
/// addressing unit is the filesystem's block size, so a block-addressed anomaly projects to
/// the byte offset that block sits at.
pub type ScanReport = crate::ScanReport<Anomaly>;

/// One resolved directory entry: a name and the inode it points at.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Entry {
    /// Entry name.
    pub name: Vec<u8>,
    /// Inode the name points at.
    pub inode: u32,
    /// File type recorded in the entry.
    pub file_type: FileType,
}

/// One name a [`walk`](Reader::walk) reached: its path, the inode number the name
/// points at, and that inode.
///
/// The number is what distinguishes a name from the file it names. Two paths sharing an
/// inode are two names for one file — a hard link — and nothing in the inode itself says
/// which other paths those are, so a consumer reconstructing the links (writing an
/// archive, counting the bytes a tree occupies) needs the number to tell one file with
/// two names from two files with identical contents.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalkEntry {
    /// Absolute path from the filesystem root, `/`-joined, always beginning with `/`.
    pub path: Vec<u8>,
    /// The inode number the name points at.
    pub number: u32,
    /// The inode itself.
    pub inode: Inode,
}

/// A read-only handle over an ext4 image on any [`Read`] + [`Seek`] source.
///
/// The filesystem may sit at an arbitrary byte offset within the source — a partition
/// inside a whole-disk image — fixed at open time. Reads seek relative to that offset
/// and return owned buffers, so nothing is borrowed from the source between calls.
///
/// A reader holds up to 256 KiB of the group descriptor, inode table and inode bitmap blocks it
/// has read, so a walk asks the source for each such block once rather than twice per inode.
/// It reads a file's blocks that sit next to each other on disk in one request, up to
/// 256 KiB, and so holds at most that much of a file at a time. Neither changes what a read
/// returns or how one fails: the source is read-only to a reader and is taken not to change
/// under it.
pub struct Reader<R> {
    /// The part of the tree a walk through the shared surface is held to, where one was named.
    part: Option<TreePart>,
    /// The source, ending where the caller's region does.
    src: Bounded<R>,
    base: u64,
    /// The bytes the source holds from [`base`](Self::base) on, measured at open through the
    /// region. Every structural bound the reader applies is derived from it, so it is the
    /// filesystem's share of the source rather than the whole of it.
    source_len: u64,
    /// Boxed, as every reader is held by value in the one type that opens any family.
    sb: Box<SuperBlock>,
    /// The superblock exactly as it sits on disk.
    ///
    /// A checksum covers the bytes an object *has*, not the bytes this crate's model of
    /// it can reproduce. The superblock carries fields no formatter is obliged to leave
    /// zero and this crate does not model — the kernel's error record, the last-orphan
    /// pointer, the mount options — and recomputing its checksum from a re-serialized
    /// [`SuperBlock`] silently zeroes every one of them. That verifies only images this
    /// crate wrote, and rejects healthy ones it did not. So the raw bytes are kept, and
    /// the checksum is computed over them.
    sb_raw: Vec<u8>,
    feature: FeatureSet,
    block_size: usize,
    policy: ReadPolicy,
    limits: Limits,
    csum_seed: Option<u32>,
    table_cache: TableCache,
    /// The copy of the superblock the filesystem was opened by, where it was not the first. Most
    /// were opened by the first, so one that was carries nothing for it.
    by_copy: Option<Box<ByCopy>>,
    /// Whether the superblock on disk carries `needs_recovery`, or the filesystem was opened by
    /// a copy and its journal holds transactions.
    needs_recovery: bool,
    /// The superblock's state as it sits on disk, before any replay: the record of how the
    /// last driver to have the filesystem put it down.
    state_on_disk: u16,
    /// What became of a journal needing recovery. Absent for a filesystem that was clean,
    /// which is most of them, so a clean one carries nothing for it.
    journal: Option<Box<Recovery>>,
    /// The deviations gone past while a replay is planned, which is from the home blocks. None
    /// where no replay is being planned.
    planning: Option<Vec<Anomaly>>,
    /// The group whose allocation was last held to its checksums, and what did not hold.
    allocation_fault: Option<(u32, Option<Box<ReadError>>)>,
    /// The logical blocks the directories of the walk in progress claim, summed: what a
    /// walk holds to the blocks the image has
    /// ([`spend_directory_blocks`](Self::spend_directory_blocks)).
    walk_dir_blocks: u64,
    /// The deviations the reads of this reader met and went on past.
    passed: PassedDeviations,
    /// The bytes of the source that are not the medium's own, by the caller's list.
    listed: Listed,
    /// Whether a pass over the whole image is running ([`scan`](Self::scan) or
    /// [`verify_checksums`](Self::verify_checksums)). Such a pass holds every checksum itself
    /// and accounts for each in its own answer, so the reads it makes along the way leave
    /// them to it.
    whole_pass: bool,
    /// Each mapping block a size check has read, beside the inode whose map named it
    /// ([`claim_tail_node`](Self::claim_tail_node)).
    tail_nodes: HashMap<u64, u32>,
    /// The mapping blocks the reads of the file last read have followed, where it is mapped by a
    /// classic block map.
    followed: FollowedMap,
    /// What the size check of each regular file more than one name reaches answered, so that
    /// a tree reaching one file by many names reads its map's tail once.
    tail_verdicts: HashMap<u32, Result<Option<ReadError>, ReadError>>,
    /// The inodes a mount is still to finish with, once [`orphans`](Self::orphans) has read
    /// them.
    orphans: Option<HashSet<u32>>,
}

/// What became of a journal needing recovery when the filesystem was opened.
struct Recovery {
    /// The blocks a replayed journal rewrites, each to the block of the image holding the
    /// copy recovery puts there. Every read consults it. Empty where the journal was not
    /// replayed.
    overlay: BTreeMap<u64, crate::replay::Copy>,
    outcome: Outcome,
}

/// A superblock held to every bound the reader rests on, the features it advertises, and its
/// block size.
type CheckedSuperblock = (SuperBlock, FeatureSet, usize);

/// Whether the journal was replayed.
enum Outcome {
    /// The log was replayed into the overlay.
    Replayed {
        /// What the replay applied.
        report: JournalReplay,
        /// Each copy it skipped, for a scan.
        skipped: Vec<ReadError>,
        /// What is wrong with the superblock on disk, where the journal carries another in its
        /// place, for a scan.
        home: Vec<ReadError>,
        /// What reading the journal from its home went past, for a scan: the replay may lay a
        /// sound copy over it, which is what the scan then reads.
        planned_past: Vec<Anomaly>,
    },
    /// The log could not be replayed, and a lenient read went ahead without it.
    NotReplayed(ReadError),
    /// The read was opened under [`JournalRecovery::AsOnDisk`], and reads every block as its
    /// home holds it.
    AsOnDisk,
}

/// What a read does with a journal the filesystem asks to have recovered.
///
/// A filesystem carrying `needs_recovery` was not unmounted cleanly, and its journal holds
/// committed transactions whose blocks have not reached their homes. Either way the image is
/// not written: the choice is which blocks a read hands back.
///
/// ```
/// # use ferrosys::ext::{JournalRecovery, OpenOptions, ReadPolicy};
/// // The blocks as the image holds them, read leniently so the open goes ahead where the
/// // filesystem asks for recovery.
/// let options = OpenOptions::new()
///     .policy(ReadPolicy::Lenient)
///     .recovery(JournalRecovery::AsOnDisk);
/// # let _ = options;
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum JournalRecovery {
    /// Replay the journal into memory as the filesystem opens, so every read returns the
    /// blocks recovery would leave: what a mount presents. [`Reader::journal_replay`] reports
    /// what was applied.
    #[default]
    Replay,
    /// Read every block as its home holds it, with the journal's transactions unapplied.
    ///
    /// A filesystem that asks for recovery is then read short of the writes its journal
    /// holds, and its home blocks may not agree with one another until they are applied. A
    /// strict open refuses it as [`ReadError::NeedsRecovery`]. A lenient open reads it, and a
    /// [`scan`](Reader::scan) reports it at [`Severity::Conformance`]. A filesystem that asks
    /// for no recovery reads the same under either choice.
    AsOnDisk,
}

/// Whether an inode is in use: what [`Reader::inode_allocation`] answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum InodeAllocation {
    /// The group's inode bitmap marks the inode in use.
    InUse,
    /// The inode is free. Its record is what was left there: a deleted file's, with the time
    /// of the deletion in [`dtime`](crate::ext::ondisk::Inode::dtime), or zeros where no file had
    /// the inode.
    Free,
    /// Nothing says whether the inode is in use, since the group's descriptor or its inode
    /// bitmap does not read or its checksum does not hold. A strict read refuses there instead.
    Unknown,
    /// The inode is free, and its slot of the inode table was never written: the group's
    /// descriptor counts it past the last inode given out and does not say the table is
    /// zeroed. What the slot's bytes hold is whatever the device held before the format.
    Uninitialized,
}

/// A copy of an ext filesystem's superblock: the one a filesystem was opened by, as
/// [`OpenOptions::superblock`] named it and [`Reader::superblock_copy`] answers, or one that
/// [`superblock_copies`] found.
///
/// A copy is written when a filesystem is made or grown, and a driver leaves it as it is
/// between. So what [`Reader::superblock`] then says of the filesystem's shape is the
/// filesystem's, and its free counts, times, state and mount record are the copy's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SuperblockCopy {
    /// The byte the copy is at, from the filesystem's first.
    pub offset: u64,
    /// The block group that holds it.
    pub group: u32,
    /// Whether the journal held the first superblock, so that replaying it put that one in the
    /// copy's place. [`Reader::superblock`] is then as current as the journal. A copy that
    /// [`superblock_copies`] found has replaced nothing.
    pub replaced: bool,
}

/// What a reader opened by a copy of the superblock holds for it.
struct ByCopy {
    copy: SuperblockCopy,
    /// What the journal did not read for, where nothing says whether it holds transactions.
    journal: Option<ReadError>,
    /// The group whose descriptor was last chosen among the first table and its copies, and
    /// what was chosen ([`chosen_descriptor`](Reader::chosen_descriptor)).
    chosen: Option<(u32, Chosen)>,
}

/// A group descriptor chosen among the first table's and its copies.
#[derive(Clone)]
struct Chosen {
    raw: Vec<u8>,
    written: Written,
    /// The block it is in and the byte within it.
    place: Option<(u64, usize)>,
}

/// When a group descriptor was written, against the filesystem as it stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Written {
    /// It is the descriptor a driver keeps: the first table's, or the journal's copy of it.
    Current,
    /// It is a copy's, written when the filesystem was made or grown. Where it places the
    /// group's bitmaps and inode table holds. Its flags, its counts and its bitmaps' checksums
    /// say what they were then.
    Earlier,
}

/// What recovering a filesystem's journal applied when the filesystem was opened.
///
/// A filesystem carrying `needs_recovery` was not unmounted cleanly, and its journal holds
/// committed transactions whose blocks have not reached their homes. The reader replays them
/// into memory as it opens the filesystem, so every read returns what a mount would present,
/// and the image itself is not written. [`Reader::journal_replay`] reports what was applied.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct JournalReplay {
    /// Committed transactions the log held.
    pub transactions: u32,
    /// Filesystem blocks the reader presents from the journal rather than from their homes.
    pub blocks: u64,
    /// Copies recovery skips because their checksum does not hold. Each block keeps the copy
    /// before it, or its home contents.
    pub skipped: u32,
}

/// How a filesystem is opened: where it begins, how strictly it is read, what it may
/// allocate, which checksum seed its metadata is verified against, and whether a journal
/// needing recovery is replayed.
///
/// Every input to [`Reader::open_with`] is a field here rather than a parameter, so a
/// knob the reader grows arrives as a field a caller may ignore.
///
/// ```
/// # use ferrosys::ext::{OpenOptions, ReadPolicy, Reader};
/// # let image: Vec<u8> = Vec::new();
/// // A filesystem inside a partition, read leniently so a scan can describe what is
/// // wrong with it rather than the open refusing it.
/// let options = OpenOptions::new().base(1 << 20).policy(ReadPolicy::Lenient);
/// # let _ = options;
/// # let _ = image;
/// ```
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct OpenOptions {
    /// Where the filesystem begins, how strictly it is read, and what one read may
    /// allocate — the crate's [`OpenOptions`](crate::OpenOptions), which mean exactly what
    /// they mean there.
    ///
    /// Held rather than flattened, so an input every family takes is added in one place and
    /// reaches every family at once. The three builders below set through it, so a caller
    /// writes `OpenOptions::new().base(..)` either way.
    pub common: crate::OpenOptions,
    /// The `metadata_csum` seed to verify against, overriding the one the image implies.
    ///
    /// A filesystem's checksums are computed from a seed: the value stored in the
    /// superblock when `metadata_csum_seed` is set, and one derived from the UUID
    /// otherwise. Naming a seed here is for the image whose stored seed and UUID
    /// disagree — a UUID changed after the fact — where the checksums are valid against
    /// a seed the image no longer implies. `None`, the default, uses the image's own.
    pub csum_seed: Option<u32>,
    /// What a read does with a journal the filesystem asks to have recovered. Defaults to
    /// [`JournalRecovery::Replay`].
    pub recovery: JournalRecovery,
    /// The byte of the superblock copy to open by, counted from the filesystem's first. `None`,
    /// the default, opens by the first superblock, which is at byte 1024.
    pub superblock: Option<u64>,
}

impl OpenOptions {
    /// Open at the start of the source, strictly, with the default limits and the
    /// image's own checksum seed, replaying a journal that needs recovery.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            common: crate::OpenOptions::new(),
            csum_seed: None,
            recovery: JournalRecovery::Replay,
            superblock: None,
        }
    }

    /// Open a filesystem that begins `base` bytes into the source.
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

    /// Verify metadata checksums against `seed` rather than the one the image implies.
    #[must_use]
    pub const fn csum_seed(mut self, seed: u32) -> Self {
        self.csum_seed = Some(seed);
        self
    }

    /// Treat a journal the filesystem asks to have recovered as `recovery` says.
    #[must_use]
    pub const fn recovery(mut self, recovery: JournalRecovery) -> Self {
        self.recovery = recovery;
        self
    }

    /// Open by the superblock copy at byte `offset`, counted from the filesystem's first, for a
    /// filesystem whose first superblock is lost.
    ///
    /// Where a copy lies follows from the block size and the blocks in a group, so an offset
    /// names one copy and a group number alone does not. At the defaults of 4096-byte blocks,
    /// the first copy is at byte 134217728.
    ///
    /// - The copy is held to its own account of where it lies, and refused as
    ///   [`ReadError::NoSuperblockCopy`] where the two disagree. A copy that belongs to another
    ///   filesystem on the same device can pass, so the identifier in what opens is for the
    ///   caller to compare.
    /// - A group's descriptor is the first table's where that holds to its checksum, and
    ///   otherwise the copy's. A copy's says where the group's bitmaps and inode table are. It
    ///   does not say what is in use, so each inode with a record is held to its checksum.
    /// - The journal says whether it holds transactions to replay, since a copy does not record
    ///   it. A journal that does not read is [`ReadError::JournalUnread`], which a strict open
    ///   refuses.
    ///
    /// [`Reader::superblock_copy`] answers the copy that was used.
    ///
    /// ```
    /// # use ferrosys::ext::{OpenOptions, ReadError, Reader};
    /// # let image = std::io::Cursor::new(vec![0u8; 1 << 20]);
    /// let options = OpenOptions::new().superblock(134_217_728);
    /// # assert!(matches!(
    /// #     Reader::open_with(image, &options),
    /// #     Err(ReadError::NoSuperblockCopy { .. })
    /// # ));
    /// ```
    #[must_use]
    pub const fn superblock(mut self, offset: u64) -> Self {
        self.superblock = Some(offset);
        self
    }
}

impl<R: Read + Seek> Reader<R> {
    /// Open a filesystem at the start of `src` under the default [`OpenOptions`].
    ///
    /// # Errors
    ///
    /// [`ReadError::Parse`] if the superblock's magic is wrong; [`ReadError::Io`] if
    /// the source cannot be read; [`ReadError::UnsupportedIncompat`] if it advertises an
    /// `incompat` feature this reader does not follow (the default policy is strict);
    /// [`ReadError::UnsupportedLayout`] for a layout it does not place, `bigalloc` at a
    /// 1024-byte block; and the journal errors [`open_with`](Self::open_with) names, where the
    /// filesystem needs recovery.
    pub fn open(src: R) -> Result<Self, ReadError> {
        Self::open_with(src, &OpenOptions::new())
    }

    /// Open a filesystem under `options`: where in `src` it begins, how strictly to read
    /// it, what it may allocate, and which checksum seed to verify against.
    ///
    /// # Errors
    ///
    /// [`ReadError::Parse`] if the superblock's magic is wrong; [`ReadError::Io`] if
    /// the source cannot be read or sought (a source too short to hold a superblock
    /// among them); [`ReadError::UnsupportedIncompat`] if it advertises an `incompat`
    /// feature this reader does not follow and the policy is [`ReadPolicy::Strict`]. A
    /// lenient open accepts such an image so a [`scan`](Self::scan) can report it.
    /// [`ReadError::UnsupportedLayout`] under either policy for a layout this reader does not
    /// place, `bigalloc` at a 1024-byte block. Under a strict policy, also
    /// [`ReadError::ChecksumMismatch`] where the image carries checksums and the superblock's
    /// does not hold, and [`ReadError::SourceTooShort`] where the source ends before the last
    /// block of the filesystem recovery leaves; a lenient open keeps each as a deviation and
    /// reads on.
    ///
    /// [`ReadError::NoSuperblockCopy`] under either policy where [`OpenOptions::superblock`]
    /// names a byte that holds no copy, and [`ReadError::JournalUnread`] under a strict one where
    /// the filesystem is opened by a copy and its journal does not read.
    ///
    /// Where the filesystem needs recovery and the policy is strict, also
    /// [`ReadError::JournalUnsupported`], [`ReadError::JournalMalformed`], or
    /// [`ReadError::JournalCopyChecksum`] if its journal cannot be replayed whole. A lenient
    /// open reads what recovery can apply, and a scan reports the rest. Under
    /// [`JournalRecovery::AsOnDisk`] the journal is not replayed, and a strict open refuses
    /// such a filesystem as [`ReadError::NeedsRecovery`].
    pub fn open_with(src: R, options: &OpenOptions) -> Result<Self, ReadError> {
        let &OpenOptions {
            common:
                crate::OpenOptions {
                    base,
                    len,
                    policy,
                    limits,
                    ..
                },
            csum_seed,
            recovery,
            superblock,
        } = options;
        let mut src = Bounded::new(src, base, len);
        // The first superblock named by its offset is the first superblock.
        let superblock = superblock.filter(|&at| at != FIRST_SUPERBLOCK);
        // The primary superblock is 1024 bytes into the filesystem. A `base` a caller
        // pushed near the top of the 64-bit range cannot overflow into a small seek: the
        // sum is checked, and an offset that leaves no room for a superblock is reported
        // as out of range rather than wrapped.
        let (sb_bytes, (sb, feature, block_size), copy) = match superblock {
            None => {
                let at = offset_of(base, FIRST_SUPERBLOCK, 1).ok_or(ReadError::OutOfRange {
                    what: "bytes",
                    index: base,
                })?;
                let bytes = read_exact_at(&mut src, at, SuperBlock::SIZE)?;
                let checked = Self::checked_superblock(&bytes)?;
                (bytes, checked, None)
            }
            Some(offset) => {
                let (bytes, checked, copy) = Self::superblock_copy_at(&mut src, base, offset)?;
                (bytes, checked, Some(copy))
            }
        };
        // The `incompat` word is the one an implementation must refuse when it carries a
        // bit it does not recognize: those features change the on-disk format in ways that
        // make unaware access unsafe. A strict read refuses such an image at open; a
        // lenient read opens it so a [`scan`](Self::scan) reports the feature as an anomaly
        // rather than the open failing. `unknown_bits` on the individual words is what a
        // description still reports either way.
        let unsupported = unsupported_incompat(feature.incompat);
        if unsupported != 0 && policy.is_fatal(Severity::Structural) {
            return Err(ReadError::UnsupportedIncompat { bits: unsupported });
        }
        // What the source has for this filesystem, which every structural bound is derived
        // from. Measured here rather than at each use: a bound that governs how much a
        // verifier examines must not depend on a seek that could fail mid-read, and the
        // filesystem's length does not change under a reader.
        let source_len = src.seek(SeekFrom::End(0))?.saturating_sub(base);
        let needs_recovery = sb.feature_incompat & INCOMPAT_RECOVER != 0;
        let state_on_disk = sb.state;
        let mut reader = Self {
            part: None,
            src,
            base,
            source_len,
            sb: Box::new(sb),
            sb_raw: sb_bytes,
            feature,
            block_size,
            policy,
            limits,
            csum_seed,
            table_cache: table_cache(block_size),
            by_copy: copy.map(|copy| {
                Box::new(ByCopy {
                    copy,
                    journal: None,
                    chosen: None,
                })
            }),
            needs_recovery,
            state_on_disk,
            journal: None,
            planning: None,
            allocation_fault: None,
            walk_dir_blocks: 0,
            passed: PassedDeviations::new(),
            listed: Listed::of(&options.common),
            whole_pass: false,
            tail_nodes: HashMap::new(),
            followed: FollowedMap::default(),
            tail_verdicts: HashMap::new(),
            orphans: None,
        };
        // What a lenient open goes on past is kept as what any read does is.
        if unsupported != 0 {
            reader.note(&ReadError::UnsupportedIncompat { bits: unsupported });
        }
        reader.hold_superblock(superblock.unwrap_or(FIRST_SUPERBLOCK))?;
        // The superblock is the first object the read loads, and it is held to its checksum
        // as every later one is.
        if let Some(fault) = reader.superblock_checksum_fault() {
            reader.pass(fault)?;
        }
        if reader.by_copy.is_some() {
            // A copy does not record that the filesystem needs recovery, so the journal is
            // asked, whatever the copy says.
            match reader.journal_holds_transactions() {
                Ok(holds) => reader.needs_recovery = holds,
                Err(fault @ ReadError::BadRange(_)) => return Err(fault),
                Err(fault) if fault.is_source() => return Err(fault),
                Err(fault) => {
                    let unread = ReadError::JournalUnread {
                        fault: Box::new(fault),
                    };
                    reader.pass(unread.clone())?;
                    if let Some(by) = &mut reader.by_copy {
                        by.journal = Some(unread);
                    }
                }
            }
        }
        if reader.needs_recovery {
            // A log the source ends before is one no recovery reads, and where the source ends
            // is what is wrong with it. Any other refusal says what it met.
            let short = reader.source_short_fault();
            match recovery {
                JournalRecovery::Replay => reader.recover().map_err(|e| match (e, short) {
                    (
                        ReadError::OutOfRange { .. } | ReadError::JournalMalformed { .. },
                        Some(short),
                    ) => short,
                    (e, _) => e,
                })?,
                JournalRecovery::AsOnDisk => reader.read_as_on_disk()?,
            }
        } else {
            // What the look at the log goes past is about the journal alone, which no read of
            // the filesystem rests on while it asks for no recovery, so it is a scan's to
            // report.
            let passed = reader.passed.clone();
            let fault = reader.unasked(Self::journal_at_rest_fault);
            reader.passed = passed;
            if let Some(fault @ ReadError::JournalHoldsTransactions { .. }) = fault {
                // Read strictly, a filesystem whose log holds transactions it does not ask to
                // have recovered is refused: what its home blocks hold may not be what it
                // holds.
                reader.pass(fault)?;
            }
        }
        // A filesystem whose source ends before its last block is not all there, which every
        // read of it is held to as a scan is. The length is the one a recovery leaves:
        // observed, the pinned `e2fsck` recovers a journal whose superblock is a filesystem
        // the source holds whole, over a home copy that records more blocks than there are,
        // and calls what is left clean.
        if let Some(fault) = reader.source_short_fault() {
            reader.pass(fault)?;
        }
        Ok(reader)
    }

    /// The superblock copy `offset` bytes into the filesystem that begins at `base`, held to its
    /// own account of where it lies: the first byte of the group it names.
    ///
    /// `s_block_group_nr` has sixteen bits, and a copy in a group past 65535 records that
    /// (observed: the pinned `mke2fs`, over a filesystem of 204800 groups).
    fn superblock_copy_at(
        src: &mut Bounded<R>,
        base: u64,
        offset: u64,
    ) -> Result<(Vec<u8>, CheckedSuperblock, SuperblockCopy), ReadError> {
        let none = |detail: String| ReadError::NoSuperblockCopy { offset, detail };
        let past = || none("the source ends before it".to_string());
        let at = offset_of(base, offset, 1).ok_or_else(past)?;
        let bytes = match read_exact_at(src, at, SuperBlock::SIZE) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(past()),
            Err(e) => return Err(e.into()),
        };
        let checked = Self::checked_superblock(&bytes).map_err(|e| match e {
            ReadError::Parse(fault) => none(fault.to_string()),
            other => other,
        })?;
        let (sb, _, block_size) = &checked;
        let block_size = *block_size as u64;
        let group = offset
            .is_multiple_of(block_size)
            .then(|| (offset / block_size).checked_sub(u64::from(sb.first_data_block)))
            .flatten()
            .filter(|from| from.is_multiple_of(u64::from(sb.blocks_per_group)))
            .map(|from| from / u64::from(sb.blocks_per_group));
        let groups = (sb.blocks_count - u64::from(sb.first_data_block))
            .div_ceil(u64::from(sb.blocks_per_group));
        let recorded = u64::from(sb.block_group_nr);
        match group {
            Some(group)
                if (1..groups).contains(&group) && recorded == group.min(u64::from(u16::MAX)) =>
            {
                let copy = SuperblockCopy {
                    offset,
                    group: group as u32,
                    replaced: false,
                };
                Ok((bytes, checked, copy))
            }
            _ => Err(none(format!(
                "a superblock is there, and records that it is block group {recorded}'s, in a \
                 filesystem of {groups} groups of {} blocks of {block_size} bytes, which puts \
                 it elsewhere",
                sb.blocks_per_group
            ))),
        }
    }

    /// Whether the journal holds transactions, for a filesystem opened by a copy of its
    /// superblock, and the fault where the journal does not say.
    fn journal_holds_transactions(&mut self) -> Result<bool, ReadError> {
        if self.feature.has_journal() && self.sb.journal_inum == 0 {
            return Err(ReadError::JournalUnsupported {
                feature: "a journal on another device",
            });
        }
        match self.journal_at_rest_fault() {
            None => Ok(false),
            Some(ReadError::JournalHoldsTransactions { .. }) => Ok(true),
            Some(fault) => Err(fault),
        }
    }

    /// What is wrong with the journal of a filesystem that does not ask for recovery, where
    /// something is: a journal superblock that does not read or does not hold together, or a
    /// log that holds transactions all the same.
    fn journal_at_rest_fault(&mut self) -> Option<ReadError> {
        let first = match self.journal_superblock_block() {
            Ok(Some(first)) => first,
            Ok(None) => return None,
            Err(e) => return Some(e),
        };
        let record = match self.block(first) {
            Ok(record) => record,
            Err(e) => return Some(e),
        };
        if let Err(e) = self.hold_log(first, crate::journal::SUPERBLOCK_SIZE as u64) {
            return Some(e);
        }
        // A record of the format's first version says where its log starts as one of the second
        // does, and has nothing else this asks.
        let start = if crate::journal::is_version_1(&record) {
            crate::bytes::get_u32_be(&record, crate::journal::offset::START)
        } else {
            match crate::journal::JournalSuperblock::read_from(&record) {
                Ok(superblock) => superblock.start,
                Err(e) => return Some(e.into()),
            }
        };
        let inode = match self.inode(self.sb.journal_inum) {
            Ok(inode) => inode,
            Err(e) => return Some(e),
        };
        let journal_blocks = self.journal_block_bound(&inode);
        if let Some(fault) =
            crate::replay::superblock_fault(&record, self.block_size, journal_blocks)
        {
            return Some(fault);
        }
        if start != 0 {
            return Some(ReadError::JournalHoldsTransactions { start });
        }
        Self::journal_unlinked(&inode)
    }

    /// The fault of a journal whose inode counts no links, as a deleted file's does. Observed: a
    /// Linux 7.1 kernel finds no journal there and refuses the mount, and the pinned `e2fsck`
    /// calls the journal invalid.
    fn journal_unlinked(inode: &Inode) -> Option<ReadError> {
        (inode.links_count == 0).then_some(ReadError::JournalMalformed {
            log_block: 0,
            detail: "a journal file with no links",
        })
    }

    /// The error the journal records a driver stopped it for, where its superblock holds
    /// together and records one.
    fn journal_error(&mut self) -> Option<ReadError> {
        let first = self.journal_superblock_block().ok()??;
        let record = self.block(first).ok()?;
        // Both versions of the record hold the word in one place.
        if !crate::journal::is_version_1(&record) {
            crate::journal::JournalSuperblock::read_from(&record).ok()?;
        }
        let inode = self.inode(self.sb.journal_inum).ok()?;
        let journal_blocks = self.journal_block_bound(&inode);
        if crate::replay::superblock_fault(&record, self.block_size, journal_blocks).is_some() {
            return None;
        }
        let code = crate::bytes::get_u32_be(&record, crate::journal::offset::ERRNO) as i32;
        (code != 0).then_some(ReadError::JournalError { code })
    }

    /// The most blocks the journal file `inode` can hold a log in: its length, held to the
    /// blocks the image holds.
    ///
    /// Observed: `mke2fs` allocates every block of a journal, and a log block is one the
    /// journal maps. A block map can name one physical block from millions of logical slots,
    /// so a journal of the inode's length could make a walk of the log visit far more blocks
    /// than the image has, each visit a block read.
    fn journal_block_bound(&mut self, inode: &Inode) -> u64 {
        (self.file_len(inode) / self.block_size as u64).min(self.materialized_block_bound())
    }

    /// Parse the superblock in `sb_bytes` and hold it to every bound the reader rests on,
    /// answering with the feature set it advertises and its block size.
    ///
    /// Opening applies it to the superblock on disk, and recovery to the one a replayed
    /// journal leaves, so a transaction carrying the superblock's block is held to exactly
    /// what the home copy was.
    fn checked_superblock(sb_bytes: &[u8]) -> Result<CheckedSuperblock, ReadError> {
        let mut sb = SuperBlock::read_from(sb_bytes)?;
        // A revision-0 filesystem predates the fields that describe an inode's size and
        // the first inode a file may use: the words hold zero and the values are fixed
        // by the revision — the 128-byte classic inode, and inode 11. Resolving them
        // here is what lets the rest of the reader treat every revision alike, and it is
        // the resolved value a caller sees. The raw bytes the checksum covers are kept
        // separately, so this does not disturb it.
        if sb.rev_level == 0 {
            sb.inode_size = GOOD_OLD_INODE_SIZE as u16;
            sb.first_ino = GOOD_OLD_FIRST_INODE;
        }
        // ext4 block sizes are 1024 << (0..=6) bytes; a larger shift value is a
        // malformed superblock, rejected rather than shifted into overflow.
        if sb.log_block_size > 6 {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_log_block_size",
                value: u64::from(sb.log_block_size),
            }));
        }
        let block_size = 1024usize << sb.log_block_size;
        // The inode size is a power of two from 128 up to the block size (observed: the pinned
        // `dumpe2fs` and `e2fsck` refuse a superblock giving 192 or 384); an odd value
        // such as 33-63 would give a descriptor stride the on-disk format never uses and
        // make every inode offset wrong, so it is rejected here rather than read into
        // garbage.
        if !sb.inode_size.is_power_of_two()
            || sb.inode_size < 128
            || usize::from(sb.inode_size) > block_size
        {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_inode_size",
                value: u64::from(sb.inode_size),
            }));
        }
        let feature = FeatureSet {
            compat: crate::feature::Compat::from_bits(sb.feature_compat),
            incompat: Incompat::from_bits(sb.feature_incompat),
            ro_compat: crate::feature::RoCompat::from_bits(sb.feature_ro_compat),
            block_size: block_size as u32,
            inode_size: sb.inode_size,
        };
        // The group-descriptor size is load-bearing only under `64bit`: it sets both the
        // stride between descriptors and the width their checksum covers. Without the
        // feature the reader uses the 32-byte classic form whatever the word holds, so
        // the field is not consulted and not constrained: the documentation's Super Block
        // page gives it a meaning only when `64bit` is set. Under `64bit` it is held to a
        // power of two from the 64 bytes of the documented 64-bit descriptor
        // (`GroupDescriptor::SIZE_64`) up to the block size, which is this crate's bound. A
        // 32-byte value
        // would read a 64-bit table at half its stride and check it at the wrong width; a
        // value past the block size would run each descriptor beyond its own block.
        //
        // This is also the bound [`desc_size`](Self::desc_size) rests on: it is what makes
        // every width the reader hands the on-disk layer one that layer has a form for.
        if feature.is_64bit()
            && (!sb.desc_size.is_power_of_two()
                || usize::from(sb.desc_size) < GroupDescriptor::SIZE_64
                || usize::from(sb.desc_size) > block_size)
        {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_desc_size",
                value: u64::from(sb.desc_size),
            }));
        }
        // A group holds at least one block and at most what its one-block block bitmap
        // indexes, and at least one inode and at most what its one-block inode bitmap does.
        // Both fields divide, and both decide how much of the filesystem is examined at all:
        // a zero `s_blocks_per_group` makes the group count zero, so every scan loop runs no
        // times and reports a clean filesystem; a zero `s_inodes_per_group` lets the group
        // loop run and examines no inode in any of them, while `inode_raw` answers
        // `NoSuchInode` for every number — a filesystem with no readable inode at all,
        // reported clean. `e2fsck` refuses both, and `is_clean()` is the verdict a forensic
        // caller acts on, so they are refused here rather than scanned around.
        let per_group_cap = 8 * block_size as u64;
        // Under `bigalloc` the block bitmap indexes clusters, so a group's blocks are its
        // bitmap's clusters times the blocks a cluster holds.
        let blocks_cap = per_group_cap * blocks_per_cluster(&sb);
        if sb.blocks_per_group == 0 || u64::from(sb.blocks_per_group) > blocks_cap {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_blocks_per_group",
                value: u64::from(sb.blocks_per_group),
            }));
        }
        if sb.inodes_per_group == 0 || u64::from(sb.inodes_per_group) > per_group_cap {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_inodes_per_group",
                value: u64::from(sb.inodes_per_group),
            }));
        }
        // Two more fields feed the same group count, through the subtraction rather than
        // the divisor: a block count that leaves nothing past the first data block makes
        // the addressable span zero — the same every-loop-runs-no-times scan, reported
        // clean, that the two per-group guards above exist to refuse. The first data block
        // has exactly one value per block size — the block holding the superblock — and the
        // pinned `e2fsck` refuses any other by naming that one: "Superblock first_data_block =
        // 0, should have been 1" (observed). The block count is compared against it
        // rather than against zero, because at a one-kibibyte block the canonical first
        // data block is one, and a block count of one then scans exactly as little as a
        // count of zero does.
        // Under `bigalloc` the first data block is the first cluster's, which is block 0
        // whatever the block size (observed: the pinned `mke2fs` writes 0 at a 1024-byte
        // block). At that size the superblock is in block 1 and the descriptor table in
        // block 2, a layout this reader does not place, so it is refused by name.
        if sb.feature_ro_compat & RO_COMPAT_BIGALLOC != 0 && block_size == 1024 {
            return Err(ReadError::UnsupportedLayout {
                layout: "bigalloc at a 1024-byte block, whose first data block is 0",
            });
        }
        if sb.first_data_block != u32::from(block_size == 1024) {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_first_data_block",
                value: u64::from(sb.first_data_block),
            }));
        }
        if sb.blocks_count <= u64::from(sb.first_data_block) {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_blocks_count",
                value: sb.blocks_count,
            }));
        }
        // The total inode count is the per-group count times the group count, exactly: every
        // group carries the same inode table, and the total is what bounds every inode number
        // the reader resolves and every inode a scan examines. A total below that product
        // hides the inodes past it — at zero, every one, the root included, so a scan
        // examines nothing and reports a clean filesystem, the zero-work shape the guards
        // above refuse. A total above it names inodes no group holds. The pinned
        // `dumpe2fs` and `e2fsck` refuse a superblock whose total is one either side of the
        // product, "Inode count in superblock is 2047, should be 2048" (observed), and so does
        // this.
        // The product is taken in 64 bits and checked there, so a geometry whose product
        // passes the field's 32-bit range is refused rather than wrapped onto a small total
        // that matches, and so is one that passes 64: the block count is a 64-bit field.
        let groups = (sb.blocks_count - u64::from(sb.first_data_block))
            .div_ceil(u64::from(sb.blocks_per_group));
        // And a total that agrees with its groups still has to reach the root directory, which
        // is inode 2: one inode in one group is a consistent geometry with no root, where every
        // walk begins at an inode the filesystem does not have.
        if u64::from(sb.inodes_per_group).checked_mul(groups) != Some(u64::from(sb.inodes_count))
            || sb.inodes_count < ROOT_INO
        {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_inodes_count",
                value: u64::from(sb.inodes_count),
            }));
        }
        // The first inode an ordinary file takes: the ten below eleven are the format's own at
        // every revision, and it is one the filesystem has. What is below it is what no entry
        // may name and what a scan holds to no file type, so a value past the last inode would
        // hold nothing to anything. The pinned `e2fsck` refuses the superblock at either end
        // (observed).
        if sb.first_ino < GOOD_OLD_FIRST_INODE || sb.first_ino > sb.inodes_count {
            return Err(ReadError::Parse(ParseError::InvalidField {
                structure: "superblock",
                field: "s_first_ino",
                value: u64::from(sb.first_ino),
            }));
        }
        Ok((sb, feature, block_size))
    }

    /// The parsed superblock.
    #[must_use]
    pub fn superblock(&self) -> &SuperBlock {
        &self.sb
    }

    /// An inode's ownership, permission bits and times, as the shared vocabulary carries
    /// them: the twelve bits below the file type, and a birth time where the inode records
    /// one. A creation time is in the extra area, which a 128-byte inode lacks and a foreign
    /// tool may declare short of it, so the inode's own `i_extra_isize` decides.
    #[must_use]
    pub fn metadata(&self, inode: &Inode) -> Metadata {
        let born = Inode::has_crtime(self.sb.inode_size, inode.extra_isize);
        Metadata {
            mode: inode.mode & 0o7777,
            uid: inode.uid,
            gid: inode.gid,
            atime: inode.atime,
            ctime: inode.ctime,
            mtime: inode.mtime,
            btime: born.then_some(inode.crtime),
        }
    }

    /// The feature set the image advertises.
    #[must_use]
    pub fn feature(&self) -> FeatureSet {
        self.feature
    }

    /// The ext filesystem family the image's feature words classify to
    /// ([`Profile::of`]): its ext2, ext3, or ext4 label.
    #[must_use]
    pub fn profile(&self) -> Profile {
        Profile::of(self.feature)
    }

    /// The conformance-strictness policy this handle reads under.
    #[must_use]
    pub fn policy(&self) -> ReadPolicy {
        self.policy
    }

    /// Read `len` bytes at `offset` bytes into the filesystem into an owned buffer. A
    /// read that runs off the end of the source is reported as an out-of-range
    /// reference, not a raw i/o error, so callers can relabel it to the referent.
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ReadError> {
        let mut bytes = self.read_home(offset, len)?;
        if len > 0 && self.journal.as_ref().is_some_and(|j| !j.overlay.is_empty()) {
            self.lay_over(offset, &mut bytes)?;
        }
        Ok(bytes)
    }

    /// Replace the bytes of every block a replayed journal rewrites within `bytes`, which
    /// were read from their homes at `offset`.
    ///
    /// A copy is read from where the journal holds it, by [`read_home`](Self::read_home), so
    /// laying one over never consults the overlay again.
    fn lay_over(&mut self, offset: u64, bytes: &mut [u8]) -> Result<(), ReadError> {
        let bs = self.block_size as u64;
        let end = offset.saturating_add(bytes.len() as u64);
        let first = offset / bs;
        let last = (end - 1) / bs;
        let copies: Vec<(u64, crate::replay::Copy)> = self
            .journal
            .as_ref()
            .map(|j| {
                j.overlay
                    .range(first..=last)
                    .map(|(&home, &copy)| (home, copy))
                    .collect()
            })
            .unwrap_or_default();
        for (home, copy) in copies {
            let at = offset_of(0, copy.at, bs).ok_or(ReadError::OutOfRange {
                what: "block",
                index: copy.at,
            })?;
            let mut block = self.read_home(at, self.block_size)?;
            if copy.escaped {
                // The log zeroed the magic a block began with; recovery puts it back.
                block[..4].copy_from_slice(&crate::journal::JBD2_MAGIC.to_be_bytes());
            }
            // The home is between `first` and `last`, so its byte offset is inside the read
            // and the products are in range.
            let home_start = home * bs;
            let lo = home_start.max(offset);
            let hi = (home_start + bs).min(end);
            let (into, from) = ((lo - offset) as usize, (lo - home_start) as usize);
            let n = (hi - lo) as usize;
            bytes[into..into + n].copy_from_slice(&block[from..from + n]);
        }
        Ok(())
    }

    /// Read `len` bytes at `offset` bytes into the filesystem from their homes in the source,
    /// with no replayed journal laid over them.
    fn read_home(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ReadError> {
        // A base-relative offset a malformed field pushed past the 64-bit range is an
        // out-of-range reference, not an overflow.
        let past = ReadError::OutOfRange {
            what: "bytes",
            index: offset,
        };
        let Some(pos) = offset_of(self.base, offset, 1) else {
            return Err(past);
        };
        // So is one past the end of the source, which is answered here: a source may take an
        // offset it could never reach for a fault of its own rather than for its end, as a
        // file does one past 2^63.
        if offset.saturating_add(len as u64) > self.source_len {
            return Err(past);
        }
        match read_exact_at(&mut self.src, pos, len) {
            Ok(buf) => Ok(buf),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(ReadError::OutOfRange {
                what: "bytes",
                index: offset,
            }),
            Err(e) => Err(ReadError::from(e)),
        }
    }

    /// The bytes of block `block`, read into an owned buffer.
    ///
    /// Every read of a numbered block goes through here, so this is where the
    /// filesystem's own bound is applied to whatever named it — a group descriptor's
    /// bitmap or inode table, an extent tree's index entry, a directory's mapping. Each
    /// is a reference out of the image's own bytes, and each is checked against
    /// [`check_block`](Self::check_block) before any i/o rather than against the source's
    /// length alone.
    fn block(&mut self, block: u64) -> Result<Vec<u8>, ReadError> {
        self.check_block(block)?;
        // Counted from the filesystem's own first byte; `read_at` is what places that in
        // the source.
        let start = offset_of(0, block, self.block_size as u64).ok_or(ReadError::OutOfRange {
            what: "block",
            index: block,
        })?;
        match self.read_at(start, self.block_size) {
            Err(ReadError::OutOfRange { .. }) => Err(ReadError::OutOfRange {
                what: "block",
                index: block,
            }),
            other => other,
        }
    }

    /// Whether blocks `first` through `first + count - 1` are all inside the filesystem and
    /// all inside the source, so that one read of the run returns every byte of it.
    fn blocks_in_reach(&self, first: u64, count: usize) -> bool {
        let Some(end) = u64::try_from(count)
            .ok()
            .and_then(|count| first.checked_add(count))
        else {
            return false;
        };
        count > 0
            && end <= self.sb.blocks_count
            && offset_of(0, end, self.block_size as u64).is_some_and(|end| end <= self.source_len)
    }

    /// `len` bytes at `offset` out of the group descriptor table, an inode table or an inode
    /// bitmap, through the [`TableCache`].
    ///
    /// The caller has bounded the bytes by the filesystem, and they lie inside one block: a
    /// descriptor and an inode are each a power of two no larger than a block, at an offset
    /// that is a multiple of their size. That whole block is what is read and held. A block
    /// not wholly in reach — a truncated image can leave the bytes asked for inside a block
    /// whose tail is missing — is not held: the bytes are read alone, as they would be
    /// without the cache. So the cache changes how often the source is read, and never what
    /// a read returns or how one fails.
    fn table_bytes(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ReadError> {
        let bs = self.block_size as u64;
        let block = offset / bs;
        let within = usize::try_from(offset % bs).unwrap_or(usize::MAX);
        if within.saturating_add(len) > self.block_size || !self.blocks_in_reach(block, 1) {
            return self.read_at(offset, len);
        }
        if let Some(bytes) = self.table_cache.get(block) {
            return Ok(bytes[within..within + len].to_vec());
        }
        // `block` is `offset` divided by the block size, so this product is at most
        // `offset` and cannot leave the range.
        let bytes = self.read_at(block * bs, self.block_size)?;
        let out = bytes[within..within + len].to_vec();
        self.table_cache.insert(block, bytes);
        Ok(out)
    }

    /// The bytes of a run of data blocks in one read, where the whole run is in reach, or
    /// `None` where it is a hole, a single block, or not wholly in reach.
    ///
    /// The caller reads a `None` run a block at a time. That is what reports the first
    /// block out of reach, as [`block`](Self::block) names it, and writes whatever came
    /// before it — exactly what a block-at-a-time read of the run does, because it is one.
    fn read_run(&mut self, run: &Run) -> Result<Option<Vec<u8>>, ReadError> {
        if run.phys == 0 || run.len < 2 || !self.blocks_in_reach(run.phys, run.len) {
            return Ok(None);
        }
        // In reach, so the run's end is inside the source and neither product can leave
        // the range; the checked forms state it rather than rely on it.
        let bs = self.block_size as u64;
        let start = offset_of(0, run.phys, bs);
        let len = offset_of(0, run.len as u64, bs).and_then(|len| usize::try_from(len).ok());
        match (start, len) {
            (Some(start), Some(len)) => self.read_at(start, len).map(Some),
            _ => Ok(None),
        }
    }

    /// The most blocks one [`read_run`](Self::read_run) reads at this block size.
    fn max_run_blocks(&self) -> usize {
        (MAX_RUN_BYTES / self.block_size.max(1)).max(1)
    }

    /// A deviation the read in progress met: an error where the policy refuses it, and
    /// otherwise one the read goes on past, kept for
    /// [`passed_deviations`](crate::FsTree::passed_deviations).
    fn pass(&mut self, err: ReadError) -> Result<(), ReadError> {
        self.pass_as(err.anomaly(), err)
    }

    /// [`pass`](Self::pass), for a deviation met in inode `ino`'s own structures: what is kept
    /// names the inode as well as wherever the error itself points.
    fn pass_at(&mut self, err: ReadError, ino: u32) -> Result<(), ReadError> {
        self.pass_named(err, ino, None)
    }

    /// [`pass_at`](Self::pass_at), for a deviation of the entry at `path` where the read knows
    /// it: what is kept names the path as well, so an entry the read passes over and hands out
    /// to no one is named all the same.
    fn pass_named(
        &mut self,
        err: ReadError,
        ino: u32,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        let mut anomaly = anomaly_at_inode(&err, ino);
        if let Some(path) = path {
            anomaly.detail = format!("{}: {}", crate::escape::printable(path), anomaly.detail);
        }
        self.pass_as(anomaly, err)
    }

    /// [`pass`](Self::pass), with the deviation `err` classified as `anomaly`.
    fn pass_as(&mut self, anomaly: Anomaly, err: ReadError) -> Result<(), ReadError> {
        if self.policy.is_fatal(anomaly.severity) {
            return Err(err);
        }
        self.passed.note(anomaly.to_finding(self.block_size as u32));
        if let Some(planning) = &mut self.planning
            && planning.len() < PassedDeviations::MAX
            && !planning.contains(&anomaly)
        {
            planning.push(anomaly);
        }
        Ok(())
    }

    /// Keep `err` as a deviation the read in progress goes on past.
    fn note(&mut self, err: &ReadError) {
        self.passed
            .note(err.anomaly().to_finding(self.block_size as u32));
    }

    /// `read`, asking nothing of the ranges the reader was told are bad: for what looks at the
    /// filesystem's records and hands back nothing that rests on them.
    fn unasked<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> T {
        let listed = std::mem::replace(&mut self.listed, Listed::none());
        // A descriptor chosen with the list and one chosen without it may lie in different
        // places.
        let forget = |reader: &mut Self| {
            if let (Some(by), false) = (&mut reader.by_copy, listed.is_empty()) {
                by.chosen = None;
            }
        };
        forget(self);
        let out = read(self);
        forget(self);
        self.listed = listed;
        out
    }

    /// `pass`, which goes over the whole image and holds what it reads by itself.
    fn over_the_whole<T>(&mut self, pass: impl FnOnce(&mut Self) -> T) -> T {
        let reads = std::mem::replace(&mut self.whole_pass, true);
        let out = self.unasked(pass);
        self.whole_pass = reads;
        out
    }

    /// Where the `len` bytes `at` bytes into the filesystem are read from: their homes, and the
    /// journal's copy of each block of them that a replay rewrites.
    fn pieces(&self, at: u64, len: u64) -> Vec<Piece> {
        let bs = self.block_size as u64;
        let end = at.saturating_add(len);
        let mut pieces = Vec::new();
        let mut from = at;
        if let Some(journal) = &self.journal {
            for (&home, copy) in journal.overlay.range(at / bs..end.div_ceil(bs)) {
                let home = home * bs;
                let (lo, hi) = (home.max(at), (home + bs).min(end));
                pieces.push(Piece {
                    into: from - at,
                    stored: from,
                    len: lo - from,
                });
                pieces.push(Piece {
                    into: lo - at,
                    stored: copy.at.saturating_mul(bs).saturating_add(lo - home),
                    len: hi - lo,
                });
                from = hi;
            }
        }
        pieces.push(Piece {
            into: from - at,
            stored: from,
            len: end - from,
        });
        pieces
    }

    /// What the `len` bytes `at` bytes into the filesystem take in of the listed ranges, where
    /// they are read from.
    fn listed_in(&self, at: u64, len: u64) -> Vec<Met> {
        if self.listed.is_empty() {
            return Vec::new();
        }
        let mut met = Vec::new();
        for piece in self.pieces(at, len) {
            for range in self.listed.within(piece.stored, piece.len) {
                let at = self.listed.in_file(&range, piece.stored, piece.into).offset;
                met.push(Met { range, at });
            }
        }
        met
    }

    /// [`listed_in`](Self::listed_in), for the `len` bytes from byte `within` of block `block`.
    fn listed_in_block(&self, block: u64, within: u64, len: u64) -> Vec<Met> {
        if self.listed.is_empty() {
            return Vec::new();
        }
        offset_of(within, block, self.block_size as u64)
            .map_or_else(Vec::new, |at| self.listed_in(at, len))
    }

    /// Hold a record the read in progress rests on, `what` in words, to having been read from
    /// none of the listed bytes: `met` are those it was. Refused under a policy that refuses
    /// damage, and otherwise kept as a deviation, which `described` classifies.
    ///
    /// It is no fault of the filesystem, so a scan is told nothing of one met planning a
    /// recovery.
    fn hold_listed<'m>(
        &mut self,
        what: &'static str,
        met: impl IntoIterator<Item = &'m crate::BadRange>,
        described: impl FnOnce(&ReadError) -> Anomaly,
    ) -> Result<(), ReadError> {
        self.passed
            .hold_listed(self.policy, what, met, described, self.block_size as u32)
    }

    /// [`hold_listed`](Self::hold_listed), for a record of `category` at `location`.
    fn hold_record(
        &mut self,
        what: &'static str,
        met: &[Met],
        category: Category,
        location: Location,
    ) -> Result<(), ReadError> {
        self.hold_listed(what, met.iter().map(|met| &met.range), |err| Anomaly {
            category,
            location,
            ..err.anomaly()
        })
    }

    /// [`hold_record`](Self::hold_record), for the superblock `at` bytes into the filesystem.
    fn hold_superblock(&mut self, at: u64) -> Result<(), ReadError> {
        let met = self.listed_in(at, SuperBlock::SIZE as u64);
        self.hold_record(
            "the superblock",
            &met,
            Category::Superblock,
            Location::default(),
        )
    }

    /// [`hold_record`](Self::hold_record), for the first `len` bytes of block `block`, which
    /// say what the journal's log holds.
    fn hold_log(&mut self, block: u64, len: u64) -> Result<(), ReadError> {
        let met = self.listed_in_block(block, 0, len);
        let location = Location {
            block: Some(block),
            ..Location::default()
        };
        self.hold_record("the journal's log", &met, Category::Journal, location)
    }

    /// Hold the record of inode `number` to the listed ranges. `names` says that it is a
    /// directory's, so that names may be missing where it is listed, and `path` is the one it
    /// was reached by, where it was.
    fn hold_inode_record(
        &mut self,
        number: u32,
        names: bool,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        let met = self.listed_in_inode(number)?;
        let records = Records {
            number,
            path,
            block: None,
        };
        self.hold_listed("the inode", met.iter().map(|met| &met.range), |err| {
            let mut anomaly = if names {
                names_missing(err, records)
            } else {
                records.name(anomaly_at_inode(err, number))
            };
            anomaly.category = Category::Inode;
            anomaly
        })
    }

    /// What the record of inode `number` takes in of the listed ranges.
    fn listed_in_inode(&mut self, number: u32) -> Result<Vec<Met>, ReadError> {
        if self.listed.is_empty() || number == 0 {
            return Ok(Vec::new());
        }
        let at = self.inode_place(number)?;
        Ok(self.listed_in(at, u64::from(self.sb.inode_size)))
    }

    /// Hold what the inode bitmap of group `group` says of the inodes `inodes`, counted within
    /// the group, to the listed ranges.
    fn hold_inode_bitmap(
        &mut self,
        group: u32,
        inodes: std::ops::Range<u32>,
    ) -> Result<(), ReadError> {
        if self.listed.is_empty() {
            return Ok(());
        }
        let bitmap = self.group_descriptor(group)?.inode_bitmap;
        let bytes = u64::from(inodes.start / 8)..u64::from(inodes.end.div_ceil(8));
        let met = self.listed_in_block(bitmap, bytes.start, bytes.end - bytes.start);
        self.hold_record(
            "the group's inode bitmap",
            &met,
            Category::Bitmap,
            Location::at_group(group),
        )
    }

    /// Hold what the listing of a directory rests on in `block`, the bytes of the block
    /// `records` names, to the listed ranges.
    fn hold_dir_records(&mut self, records: Records<'_>, block: &[u8]) -> Result<(), ReadError> {
        let Some(phys) = records.block else {
            return Ok(());
        };
        let mut met = self.listed_in_block(phys, 0, block.len() as u64);
        if met.is_empty() {
            return Ok(());
        }
        let held = listing_rests_on(block);
        met.retain(|met| {
            let end = met.at + met.range.length;
            held.iter()
                .any(|held| held.start < end && met.at < held.end)
        });
        let met = met.iter().map(|met| &met.range);
        self.hold_listed("the directory's block", met, |err| {
            names_missing(err, records)
        })
    }

    /// Hold the map that led to `doubts` to the listed ranges, for a map that is read for a
    /// record of `category` and not for a file's content. `what` is the map, in words, and
    /// `number` the inode it is of.
    fn hold_doubts(
        &mut self,
        what: &'static str,
        doubts: &[Doubt],
        category: Category,
        number: u32,
    ) -> Result<(), ReadError> {
        self.hold_listed(what, doubts.iter().map(|doubt| &doubt.range), |err| {
            Anomaly {
                category,
                ..anomaly_at_inode(err, number)
            }
        })
    }

    /// Replay the journal of a filesystem that needs recovery, and lay it over every read.
    ///
    /// What cannot be replayed is refused under a policy that is fatal at its severity, and
    /// otherwise recorded for [`scan`](Self::scan) while the reader goes ahead with the homes
    /// as they are. The superblock is read again through the replay and held to every bound
    /// the first read was, since a transaction may carry its block.
    fn recover(&mut self) -> Result<(), ReadError> {
        let fault = match self.replay_journal() {
            Ok(()) => return Ok(()),
            Err(fault) => fault,
        };
        // Nothing of a replay that failed is kept.
        self.journal = None;
        if let Some(by) = &mut self.by_copy {
            by.copy.replaced = false;
        }
        self.forget_homes();
        self.pass(fault.clone())?;
        self.journal = Some(Box::new(Recovery {
            overlay: BTreeMap::new(),
            outcome: Outcome::NotReplayed(fault),
        }));
        Ok(())
    }

    /// Leave the journal of a filesystem that needs recovery as it is, where the read was asked
    /// to: refused under a strict policy, and recorded for [`scan`](Self::scan) otherwise.
    fn read_as_on_disk(&mut self) -> Result<(), ReadError> {
        self.pass(ReadError::NeedsRecovery)?;
        self.journal = Some(Box::new(Recovery {
            overlay: BTreeMap::new(),
            outcome: Outcome::AsOnDisk,
        }));
        Ok(())
    }

    /// Whether the filesystem asks for recovery and the read leaves its journal as it is.
    fn reads_as_on_disk(&self) -> bool {
        matches!(
            self.journal.as_deref().map(|j| &j.outcome),
            Some(Outcome::AsOnDisk)
        )
    }

    /// Plan the replay, install it, and take the superblock it leaves.
    fn replay_journal(&mut self) -> Result<(), ReadError> {
        // What the plan goes past is in the home blocks, and the replay it leads to can lay a
        // sound copy over what was wrong there. So it is kept for a scan here.
        self.planning = Some(Vec::new());
        let planned = self.plan_replay();
        let planned_past = self.planning.take().unwrap_or_default();
        let replay = planned?;
        let skipped: Vec<ReadError> = replay.skipped.iter().map(|&s| ReadError::from(s)).collect();
        for fault in &skipped {
            self.pass(fault.clone())?;
        }
        let report = JournalReplay {
            transactions: replay.transactions,
            blocks: replay.copies.len() as u64,
            skipped: u32::try_from(skipped.len()).unwrap_or(u32::MAX),
        };
        // The superblock on disk is what a driver opens, before it has a journal to recover.
        let home = self.superblock_opening_faults();
        self.journal = Some(Box::new(Recovery {
            overlay: replay.copies,
            outcome: Outcome::Replayed {
                report,
                skipped,
                home: Vec::new(),
                planned_past,
            },
        }));
        self.forget_homes();
        // Opened by a copy, the first superblock is what was lost, so what a replay leaves is
        // the journal's where it holds one, and the copy where it holds none.
        if let Some(by) = &mut self.by_copy {
            let first = FIRST_SUPERBLOCK / self.block_size as u64;
            let journaled = self.journal.as_ref();
            if !journaled.is_some_and(|j| j.overlay.contains_key(&first)) {
                return Ok(());
            }
            by.copy.replaced = true;
        }
        let sb_bytes = self.read_at(FIRST_SUPERBLOCK, SuperBlock::SIZE)?;
        self.hold_superblock(FIRST_SUPERBLOCK)?;
        if sb_bytes != self.sb_raw
            && let Some(Outcome::Replayed { home: kept, .. }) =
                self.journal.as_deref_mut().map(|j| &mut j.outcome)
        {
            *kept = home;
        }
        let (sb, feature, block_size) = Self::checked_superblock(&sb_bytes)?;
        if block_size != self.block_size {
            return Err(ReadError::JournalMalformed {
                log_block: 0,
                detail: "a replayed superblock naming a different block size",
            });
        }
        let unsupported = unsupported_incompat(feature.incompat);
        if unsupported != 0 {
            self.pass(ReadError::UnsupportedIncompat { bits: unsupported })?;
        }
        *self.sb = sb;
        self.sb_raw = sb_bytes;
        self.feature = feature;
        // The superblock a replay leaves is the one every read after it rests on, so it is held
        // to its checksum as the one on disk was.
        if let Some(fault) = self.superblock_checksum_fault() {
            self.pass(fault)?;
        }
        Ok(())
    }

    /// Drop what was read and judged of the home blocks, which a replay lays other bytes over.
    fn forget_homes(&mut self) {
        self.table_cache = table_cache(self.block_size);
        if let Some(by) = &mut self.by_copy {
            by.chosen = None;
        }
        self.allocation_fault = None;
    }

    /// Decide what recovering the journal would apply, reading the log from the homes.
    fn plan_replay(&mut self) -> Result<crate::replay::Replay, ReadError> {
        // `needs_recovery` says a journal holds what recovery applies, so a filesystem without
        // one that sets it does not hold together, which is what `e2fsck` reports of it. One
        // whose journal is not an inode keeps it on another device, which this reader does
        // not have.
        if !self.feature.has_journal() {
            return Err(ReadError::JournalMalformed {
                log_block: 0,
                detail: "a filesystem needing recovery that has no journal",
            });
        }
        if self.sb.journal_inum == 0 {
            return Err(ReadError::JournalUnsupported {
                feature: "a journal on another device",
            });
        }
        let inode = self.inode(self.sb.journal_inum)?;
        if let Some(fault) = Self::journal_unlinked(&inode) {
            self.pass(fault)?;
        }
        // The journal is held to the blocks the image holds, not only to the length its inode
        // claims.
        let journal_blocks = self.journal_block_bound(&inode);
        let block_size = self.block_size;
        let mut log = JournalLog {
            reader: self,
            inode,
            window: None,
        };
        let superblock = crate::replay::Log::read_record(&mut log, 0)?;
        let replay = crate::replay::plan(&superblock, block_size, journal_blocks, &mut log)?;
        // A filesystem that grew and was not unmounted holds its new length in the log alone,
        // beside copies of the blocks it gained. Observed: the pinned `e2fsck` recovers one,
        // and calls what is left clean.
        let blocks = self.blocks_count_replayed(&replay)?;
        replay.hold_to(blocks.max(self.sb.blocks_count))?;
        Ok(replay)
    }

    /// How many blocks the superblock `replay` leaves records, or zero where the log carries no
    /// copy of it that parses.
    fn blocks_count_replayed(&mut self, replay: &crate::replay::Replay) -> Result<u64, ReadError> {
        let bs = self.block_size as u64;
        let Some(copy) = replay.copies.get(&(1024 / bs)) else {
            return Ok(0);
        };
        let at = offset_of(1024 % bs, copy.at, bs).ok_or(ReadError::OutOfRange {
            what: "block",
            index: copy.at,
        })?;
        let bytes = self.read_home(at, SuperBlock::SIZE)?;
        Ok(SuperBlock::read_from(&bytes).map_or(0, |sb| sb.blocks_count))
    }

    /// This reader with a [`TableCache`] of `capacity` blocks, for the tests that compare
    /// what the source is asked for at one size against another.
    #[cfg(test)]
    fn with_table_capacity(mut self, capacity: usize) -> Self {
        self.table_cache = TableCache::new(capacity);
        self
    }

    /// Read the descriptor for group `group` from the primary descriptor table.
    ///
    /// Of a filesystem opened by a copy of its superblock ([`OpenOptions::superblock`]), the
    /// first table's descriptor is answered where it holds to its checksum, and otherwise the
    /// copy's. A copy's flags and counts, and the checksums it records of the bitmaps, are those
    /// of when it was written.
    ///
    /// # Errors
    ///
    /// [`ReadError::Parse`] if the descriptor cannot be read; [`ReadError::OutOfRange`]
    /// if the table does not reach it.
    pub fn group_descriptor(&mut self, group: u32) -> Result<GroupDescriptor, ReadError> {
        let raw = self.group_descriptor_raw(group)?;
        Ok(GroupDescriptor::read_from(&raw, self.desc_size())?)
    }

    /// The stride of one group descriptor on disk.
    ///
    /// `s_desc_size` describes the descriptor only under `64bit`; without that feature
    /// the field means nothing and every descriptor is the 32-byte classic form,
    /// whatever the word happens to hold. Honoring a stale 64 there would read every
    /// descriptor at the wrong offset and check it at the wrong checksum width, so the
    /// feature bit decides and the field is consulted only when it is meaningful.
    ///
    /// What bounds the `64bit` arm is [`open_with`](Self::open_with), which refuses any
    /// image whose `s_desc_size` is not a power of two from
    /// [`GroupDescriptor::SIZE_64`] up to the block size: no opened reader reaches here
    /// with a smaller one. The clamp restates that floor where the value is used, so the
    /// width handed to the on-disk layer is one it has a form for however the field was
    /// arrived at.
    fn desc_size(&self) -> usize {
        if self.feature.is_64bit() {
            debug_assert!(
                usize::from(self.sb.desc_size) >= GroupDescriptor::SIZE_64,
                "open_with admitted a 64bit image with s_desc_size {}",
                self.sb.desc_size
            );
            self.sb.desc_size.max(GroupDescriptor::SIZE_32 as u16) as usize
        } else {
            GroupDescriptor::SIZE_32
        }
    }

    /// The block holding group `group`'s descriptor, and where in that block it begins.
    ///
    /// A filesystem without `meta_bg` keeps every descriptor in one table, in the blocks
    /// after the superblock. One with `meta_bg` splits the table into meta-groups — each the
    /// run of groups whose descriptors fill one block — and keeps each meta-group's block at
    /// the start of the meta-group's own first group, after the superblock copy where that
    /// group carries one. The meta-groups before `s_first_meta_bg` keep the contiguous
    /// table: that field counts meta-groups, which is where a filesystem converted while it
    /// grew still holds the table it had before.
    ///
    /// The layout is the ext4 documentation's (Meta Block Groups), and every place was
    /// confirmed against the "Group descriptor at" lines `dumpe2fs` prints, over images the
    /// pinned `mke2fs` wrote and images a Linux kernel converted as it grew them.
    ///
    /// `None` where a field the image supplies would carry the arithmetic past the 64-bit
    /// range, which the caller reports as the group being out of range.
    fn descriptor_place(&self, group: u32) -> Option<(u64, usize)> {
        let (meta_group, within, per_block) = self.meta_group_of(group)?;
        let block = if self.keeps_own_descriptors(meta_group) {
            self.meta_group_block(meta_group.checked_mul(per_block)?)?
        } else {
            u64::from(self.sb.first_data_block)
                .checked_add(1)?
                .checked_add(u64::from(meta_group))?
        };
        Some((block, within))
    }

    /// The meta-group of `group`, the run of groups whose descriptors fill one block; where in
    /// that block the group's own descriptor begins; and how many groups a meta-group has.
    fn meta_group_of(&self, group: u32) -> Option<(u32, usize, u32)> {
        let desc_size = self.desc_size();
        let per_block = u32::try_from(self.block_size / desc_size).ok()?.max(1);
        let within = (group % per_block) as usize * desc_size;
        Some((group / per_block, within, per_block))
    }

    /// Whether `meta_group` keeps its descriptors in its own groups rather than in the table
    /// after each superblock.
    fn keeps_own_descriptors(&self, meta_group: u32) -> bool {
        self.feature.incompat.contains(Incompat::META_BG) && meta_group >= self.sb.first_meta_bg
    }

    /// The first block of `group`.
    fn group_start(&self, group: u32) -> u64 {
        // Three 32-bit numbers, whose product and sum a 64-bit one always holds.
        u64::from(self.sb.first_data_block) + u64::from(group) * u64::from(self.sb.blocks_per_group)
    }

    /// The block of a meta-group's descriptors that `group`, one of the three groups of it that
    /// hold one, holds.
    fn meta_group_block(&self, group: u32) -> Option<u64> {
        self.group_start(group)
            .checked_add(u64::from(carries_superblock(group, &self.sb)))
    }

    /// Where the filesystem holds group `group`'s descriptor again, `copy`'s own table first.
    ///
    /// A table follows each superblock copy, so the ones after `copy` and after a few others are
    /// answered. A meta-group that keeps its own has it in its second group and its last
    /// (documented). A filesystem that keeps both, having been grown past its first table, has
    /// that table after the superblocks of the groups it describes and no later one (observed:
    /// one a Linux kernel grew).
    fn descriptor_copies(&self, group: u32, copy: SuperblockCopy) -> Vec<(u64, usize)> {
        /// How many tables are asked for one descriptor. Every group holds one without
        /// `sparse_super`, and a filesystem has as many groups as its superblock says.
        const TABLES: usize = 8;
        let Some((meta_group, within, per_block)) = self.meta_group_of(group) else {
            return Vec::new();
        };
        let count = self.group_count();
        if self.keeps_own_descriptors(meta_group) {
            let first = meta_group.saturating_mul(per_block);
            let mut groups = vec![first.saturating_add(1), first.saturating_add(per_block - 1)];
            groups.dedup();
            return groups
                .into_iter()
                .filter(|&g| g > first && g < count)
                .filter_map(|g| Some((self.meta_group_block(g)?, within)))
                .collect();
        }
        let named = self.sb.backup_bgs.into_iter().chain(1..128);
        let others = named
            .filter(|&g| g != copy.group && g != 0 && g < count && carries_superblock(g, &self.sb));
        std::iter::once(copy.group)
            .chain(others)
            .filter(|&g| !self.keeps_own_descriptors(g / per_block))
            .take(TABLES)
            .filter_map(|g| {
                let table = self.group_start(g).checked_add(1)?;
                Some((table.checked_add(u64::from(meta_group))?, within))
            })
            .collect()
    }

    /// Whether the features give a group descriptor a checksum.
    fn descriptors_have_checksums(&self) -> bool {
        self.uninit_flags_apply()
    }

    /// The descriptor for group `group` exactly as it sits on disk, and whether it is the one a
    /// driver keeps.
    ///
    /// A filesystem opened by its first superblock has its first table's. One opened by a copy
    /// has lost the start of the device, and how much is not known. The first table's
    /// descriptor is then taken where it holds to its checksum, which the filesystem's own
    /// identifier seeds, or where the journal holds its block. Otherwise it is the first of the
    /// copies that holds. Where none does, a strict read refuses the first of them for its
    /// checksum, and a lenient one goes on with it. Where descriptors have no checksum the first
    /// table's cannot be told from what was written over it, so the copy's is taken.
    fn chosen_descriptor(&mut self, group: u32) -> Result<(Vec<u8>, Written), ReadError> {
        let first = self.descriptor_place(group);
        let Chosen {
            raw,
            written,
            place,
        } = match &self.by_copy {
            None => Chosen {
                raw: self.descriptor_at(group, first)?,
                written: Written::Current,
                place: first,
            },
            Some(by) => match &by.chosen {
                Some((held, chosen)) if *held == group => chosen.clone(),
                _ => self.choose_descriptor(group, first, by.copy)?,
            },
        };
        let met = self.listed_descriptor(place);
        self.hold_record(
            "the group's descriptor",
            &met,
            Category::GroupDescriptor,
            Location::at_group(group),
        )?;
        Ok((raw, written))
    }

    /// What the group descriptor at `place`, a block and the byte within it, takes in of the
    /// listed ranges.
    fn listed_descriptor(&self, place: Option<(u64, usize)>) -> Vec<Met> {
        place.map_or_else(Vec::new, |(block, within)| {
            self.listed_in_block(block, within as u64, self.desc_size() as u64)
        })
    }

    /// The descriptor of group `group` for a filesystem opened by `copy` of its superblock, as
    /// [`chosen_descriptor`](Self::chosen_descriptor) states, `first` being its place in the
    /// first table. One that holds outside the listed ranges is taken before one in them.
    fn choose_descriptor(
        &mut self,
        group: u32,
        first: Option<(u64, usize)>,
        copy: SuperblockCopy,
    ) -> Result<Chosen, ReadError> {
        let checked = self.descriptors_have_checksums();
        let journaled = first.is_some_and(|(block, _)| {
            let journal = self.journal.as_ref();
            journal.is_some_and(|j| j.overlay.contains_key(&block))
        });
        let copies = self.descriptor_copies(group, copy);
        let mut places = Vec::with_capacity(copies.len() + 1);
        if checked || journaled {
            places.push((first, Written::Current));
        }
        places.extend(copies.iter().map(|&place| (Some(place), Written::Earlier)));
        // The first that holds, and the first of those outside the listed ranges.
        let (mut listed, mut found) = (None, None);
        for (place, written) in places {
            let Some(raw) = self.sound_descriptor(group, place)? else {
                continue;
            };
            let chosen = Chosen {
                raw,
                written,
                place,
            };
            if self.listed_descriptor(place).is_empty() {
                found = Some(chosen);
                break;
            }
            listed.get_or_insert(chosen);
        }
        if let (Some(_), Some(spared)) = (&found, &listed) {
            for met in self.listed_descriptor(spared.place) {
                self.passed.spare(&met.range);
            }
        }
        let chosen = match found.or(listed) {
            Some(chosen) => chosen,
            None => {
                let place = copies.first().copied().or(first);
                let raw = self.descriptor_at(group, place)?;
                let desc = GroupDescriptor::read_from(&raw, self.desc_size())?;
                if let Some(fault) = self.descriptor_fault(group, &raw, &desc) {
                    self.pass(fault)?;
                }
                Chosen {
                    raw,
                    written: Written::Earlier,
                    place,
                }
            }
        };
        if let Some(by) = &mut self.by_copy {
            by.chosen = Some((group, chosen.clone()));
        }
        Ok(chosen)
    }

    /// The descriptor of group `group` at `place`, where one reads there and holds to its
    /// checksum, if it has one. An error is the source's own.
    fn sound_descriptor(
        &mut self,
        group: u32,
        place: Option<(u64, usize)>,
    ) -> Result<Option<Vec<u8>>, ReadError> {
        let raw = match self.descriptor_at(group, place) {
            Ok(raw) => raw,
            Err(e) if e.is_source() => return Err(e),
            Err(_) => return Ok(None),
        };
        let desc = GroupDescriptor::read_from(&raw, self.desc_size())?;
        let holds = !self.descriptors_have_checksums()
            || self.descriptor_fault(group, &raw, &desc).is_none();
        Ok(holds.then_some(raw))
    }

    /// Whether group `group`'s descriptor is a copy's, whose flags, counts and bitmap checksums
    /// say what they were when it was written ([`Written::Earlier`]).
    fn is_earlier(&mut self, group: u32) -> bool {
        self.by_copy.is_some() && matches!(self.chosen_descriptor(group), Ok((_, Written::Earlier)))
    }

    /// The descriptor for group `group` exactly as it sits on disk.
    ///
    /// Its checksum covers these bytes, not a re-serialization of the parsed value, so
    /// the verifier works from them.
    fn group_descriptor_raw(&mut self, group: u32) -> Result<Vec<u8>, ReadError> {
        self.chosen_descriptor(group).map(|(raw, _)| raw)
    }

    /// The descriptor of group `group` at `place`, a block and the byte within it, or out of
    /// range where the place is none.
    fn descriptor_at(
        &mut self,
        group: u32,
        place: Option<(u64, usize)>,
    ) -> Result<Vec<u8>, ReadError> {
        let desc_size = self.desc_size();
        // Both the block's place and the descriptor's place within it come from fields the
        // image supplies, so the products are checked. Counted from the filesystem's own
        // first byte; `read_at` is what places that in the source.
        let off = place
            .and_then(|(block, within)| {
                offset_of(0, block, self.block_size as u64)?.checked_add(within as u64)
            })
            .ok_or(ReadError::OutOfRange {
                what: "group",
                index: u64::from(group),
            })?;
        // The table's place is set by `s_first_data_block` and its extent by the group
        // number, both of which the image supplies, so the descriptor's bytes are bounded
        // by the filesystem exactly as a block reference is. A table a malformed
        // superblock pushed past the final block would otherwise be read from whatever
        // follows an embedded filesystem.
        //
        // The descriptor's last byte is placed with the same checked arithmetic as its
        // first: a table at the top of the 64-bit range ends past it.
        let last_block = off
            .checked_add(desc_size as u64 - 1)
            .map(|last| last / self.block_size as u64);
        if last_block.is_none_or(|last| last >= self.sb.blocks_count) {
            return Err(ReadError::OutOfRange {
                what: "group",
                index: u64::from(group),
            });
        }
        match self.table_bytes(off, desc_size) {
            Err(ReadError::OutOfRange { .. }) => Err(ReadError::OutOfRange {
                what: "group",
                index: u64::from(group),
            }),
            other => other,
        }
    }

    /// The number of block groups, derived from the superblock geometry.
    ///
    /// It is the bound to iterate [`group_descriptor`](Self::group_descriptor) over,
    /// and the checked arithmetic is why: the same derivation performed on a caller's
    /// side would divide by a zero `s_blocks_per_group` on a hostile image. Opening
    /// refuses every superblock whose geometry would make this zero, so on a reader
    /// that exists it is at least one; the guards stay because this function cannot
    /// see that refusal from here.
    #[must_use]
    pub fn group_count(&self) -> u32 {
        let bpg = u64::from(self.sb.blocks_per_group);
        if bpg == 0 {
            return 0;
        }
        let addressable = self
            .sb
            .blocks_count
            .saturating_sub(u64::from(self.sb.first_data_block));
        addressable.div_ceil(bpg).min(u64::from(u32::MAX)) as u32
    }

    /// The groups the source has room for, and two more, for a group cut short at the end and
    /// one the source stops before. A group past them has no block the source holds, so a group
    /// count the superblock overstates is not what bounds a pass over the groups.
    fn groups_in_reach(&self) -> u32 {
        let blocks = self.source_len() / self.block_size as u64;
        let room = blocks / u64::from(self.sb.blocks_per_group.max(1)) + 2;
        u64::from(self.group_count()).min(room) as u32
    }

    /// The bytes the source has for this filesystem: its length from
    /// [`base`](OpenOptions::base) on. The forensic scan uses it to bound how far it will
    /// look, so a superblock count field a bit-flip inflated cannot drive a loop past the
    /// end of the source.
    ///
    /// It is measured from the base and not from the start of the source, because every
    /// bound built on it is a statement about the *filesystem*. A 16 MiB partition at the
    /// end of a 2 TiB disk image is bounded by the 16 MiB that could hold it, not by
    /// everything in front of it — which is the embedded case this reader is built for, and
    /// the case a whole-source length would bound most loosely.
    ///
    /// This is the source's apparent length, which is the only length a `Seek` source
    /// offers: a sparse file reports the size it claims, not the blocks it occupies.
    /// The bound is therefore a real limit on how far a walk reaches, and the cost of
    /// reaching it scales with the size an image claims rather than with the bytes
    /// stored for it.
    ///
    /// It is measured once, at open. A source that cannot report its end fails the open
    /// rather than reporting zero here: zero is not a conservative answer for a bound that
    /// governs how much a verifier examines — it would make every loop built on it run no
    /// times and report a filesystem with nothing wrong.
    const fn source_len(&self) -> u64 {
        self.source_len
    }

    /// The in-use inode numbers in group `g`, taken from its inode bitmap.
    ///
    /// A set bit marks an in-use inode: the reserved inodes, and every inode a
    /// directory operation has since allocated, wherever the allocator placed it. This
    /// is what a live filesystem's inodes must be enumerated from — assuming they run
    /// densely from one holds only for a freshly formatted image, and both misses an
    /// inode a `mkdir` scattered into a later group and reads a never-initialized table
    /// slot as though it held one.
    ///
    /// A group the descriptor marks `BG_INODE_UNINIT` has no inode in use and yields
    /// nothing, where a feature gives the flag its meaning (see
    /// [`uninit_flags_apply`](Self::uninit_flags_apply)); without one the bitmap is read as
    /// on any group. Bits past the group's inode count are padding, and a number past the
    /// filesystem's inode count is not an inode; both are ignored. Inodes are numbered
    /// from one, so group `g`'s first is `g * inodes_per_group + 1`. At most one block of
    /// bitmap is read, so a hostile `inodes_per_group` reaches no bit past the bytes that
    /// exist.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if the group descriptor or its inode bitmap cannot be
    /// read.
    fn group_in_use_inodes(&mut self, g: u32) -> Result<Vec<u32>, ReadError> {
        self.inodes_marked(g).map(|(numbers, _)| numbers)
    }

    /// [`group_in_use_inodes`](Self::group_in_use_inodes), and whether the bitmap marks every
    /// position past the group's last inode, as the format has it. A bitmap that is not read
    /// leaves none unmarked.
    fn inodes_marked(&mut self, g: u32) -> Result<(Vec<u32>, bool), ReadError> {
        let desc = self.group_descriptor(g)?;
        let unwritten = desc.flags & BG_INODE_UNINIT != 0 && self.uninit_flags_apply();
        // A copy's flag says that no driver had used the group when it was written. One may
        // have since, so the bitmap is read, and the inodes it marks say which: one that holds
        // is one a driver wrote, and the bitmap is then the driver's, whose every inode is in
        // use, sound or not. Where none holds, the block is whatever the device held.
        if unwritten && !self.is_earlier(g) {
            return Ok((Vec::new(), true));
        }
        let ipg = self.sb.inodes_per_group;
        let base = u64::from(g) * u64::from(ipg);
        let bmp = self.block(desc.inode_bitmap)?;
        let padded = first_clear(&bmp, u64::from(ipg)..bmp.len() as u64 * 8).is_none();
        let mut out: Vec<u32> = set_bits(&bmp, u64::from(ipg))
            .map(|bit| base + bit + 1)
            .take_while(|&number| number <= u64::from(self.sb.inodes_count))
            .map(|number| number as u32)
            .collect();
        if unwritten {
            let mut used = false;
            for &number in &out {
                used = self.holds_a_record(number)?;
                if used {
                    break;
                }
            }
            if !used {
                out.clear();
            }
        }
        Ok((out, padded))
    }

    /// Whether inode `number`'s slot holds an inode a driver wrote, by the slot alone: one that
    /// holds to its checksum, or, where inodes have none, one with a name and a type of file. A
    /// slot of zeros is one no file was given.
    fn holds_a_record(&mut self, number: u32) -> Result<bool, ReadError> {
        let raw = self.inode_raw(number)?;
        if raw.iter().all(|&byte| byte == 0) {
            return Ok(false);
        }
        if self.feature.has_metadata_csum() {
            return Ok(self.inode_checksum_fault(number, &raw).is_none());
        }
        Ok(self
            .parse_inode(number, &raw)
            .is_ok_and(|inode| inode.links_count > 0 && names_a_file_type(inode.mode)))
    }

    /// How many bits a group's block bitmap holds: one per cluster under `bigalloc`, whose
    /// clusters per group the superblock records, and one per block otherwise.
    fn bitmap_bits_per_group(&self) -> u32 {
        if self.feature.ro_compat.bits() & RO_COMPAT_BIGALLOC != 0 {
            self.sb.clusters_per_group
        } else {
            self.sb.blocks_per_group
        }
    }

    /// Whether a group descriptor's uninitialized flags mean anything: under `uninit_bg` or
    /// `metadata_csum`, the two features that define them. Documented: without either,
    /// `bg_flags` is not interpreted, so a flag there marks nothing uninitialized.
    fn uninit_flags_apply(&self) -> bool {
        self.feature.has_metadata_csum() || self.feature.ro_compat.bits() & RO_COMPAT_GDT_CSUM != 0
    }

    /// The `bg_checksum` group descriptor `group` should carry when the filesystem has
    /// `uninit_bg` and not `metadata_csum`, from its bytes `raw`, or `None` when it has no
    /// crc16 to carry.
    fn descriptor_crc16(&self, group: u32, raw: &[u8]) -> Option<u16> {
        (!self.feature.has_metadata_csum()
            && self.feature.ro_compat.bits() & RO_COMPAT_GDT_CSUM != 0)
            .then(|| recipe::group_descriptor_crc16(&self.sb.uuid, group, raw))
    }

    /// What is wrong with the checksum of group descriptor `group`, whose bytes are `raw` and
    /// parse as `desc`, where the filesystem gives descriptors one and it does not hold.
    fn descriptor_fault(
        &self,
        group: u32,
        raw: &[u8],
        desc: &GroupDescriptor,
    ) -> Option<ReadError> {
        let computed = if self.feature.has_metadata_csum() {
            self.descriptor_checksum(group, raw, &self.checksummer())
        } else {
            self.descriptor_crc16(group, raw)?
        };
        check_checksum(
            "group descriptor",
            u64::from(group),
            u32::from(desc.checksum),
            u32::from(computed),
        )
        .err()
    }

    /// The 16-bit crc32c group descriptor `group` should carry: the filesystem seed
    /// folded with the group number, then the descriptor's own bytes with the checksum
    /// field zeroed.
    fn descriptor_checksum(&self, group: u32, raw: &[u8], csum: &Crc32c) -> u16 {
        let mut buf = raw.to_vec();
        // `bg_checksum` participates as zero; every other byte participates as it is,
        // including any this crate does not model.
        put_u16(&mut buf, GroupDescriptor::CHECKSUM_OFFSET, 0);
        recipe::group_descriptor(csum, group, &buf)
    }

    /// The checksum inode `number` should carry, and the stored value to compare it
    /// against: the filesystem seed folded with the inode number and generation, then
    /// the inode's own bytes with its checksum fields zeroed.
    ///
    /// The comparison is sixteen bits wide on an inode that carries no `i_checksum_hi`,
    /// because there is no high half stored to compare a full-width value against (the
    /// ext4 documentation's Checksums page stores only the low half there). `mke2fs` leaves the reserved inodes in
    /// exactly that state, so on any filesystem it formatted, checking them at full
    /// width rejects seven healthy inodes.
    fn inode_checksum(&self, number: u32, raw: &[u8], csum: &Crc32c) -> (u32, u32) {
        let inode_size = self.sb.inode_size;
        let extra_isize = if usize::from(inode_size) > GOOD_OLD_INODE_SIZE {
            get_u16(raw, 0x80)
        } else {
            0
        };
        let has_hi = Inode::has_checksum_hi(inode_size, extra_isize);

        let mut buf = raw.to_vec();
        put_u16(&mut buf, Inode::CHECKSUM_LO_OFFSET, 0);
        let stored = {
            let lo = u32::from(get_u16(raw, Inode::CHECKSUM_LO_OFFSET));
            if has_hi {
                // The high half participates as zero only when it is a checksum field
                // at all. On an inode without one, those two bytes hold something else
                // — the head of the inline attribute region, say — and zeroing them
                // would checksum bytes the filesystem never had.
                put_u16(&mut buf, Inode::CHECKSUM_HI_OFFSET, 0);
                lo | (u32::from(get_u16(raw, Inode::CHECKSUM_HI_OFFSET)) << 16)
            } else {
                lo
            }
        };

        let generation = get_u32(raw, 0x64);
        let computed = recipe::inode(csum, number, generation, &buf, has_hi);
        (stored, computed)
    }

    /// What is wrong with the checksum of inode `number`, whose bytes on disk are `raw`, where
    /// the image carries checksums and the one the inode stores does not hold.
    fn inode_checksum_fault(&self, number: u32, raw: &[u8]) -> Option<ReadError> {
        if !self.feature.has_metadata_csum() {
            return None;
        }
        let (stored, computed) = self.inode_checksum(number, raw, &self.checksummer());
        check_checksum("inode", u64::from(number), stored, computed).err()
    }

    /// What is wrong with the superblock's checksum, where the image carries checksums and the
    /// one the superblock stores does not hold. It covers the bytes on disk, which
    /// [`sb_raw`](Self::sb_raw) keeps.
    fn superblock_checksum_fault(&self) -> Option<ReadError> {
        superblock_fault(&self.sb_raw, &self.sb, self.feature)
    }

    /// What is wrong with the checksum of the external extent node `node`, read from block
    /// `block` of a tree whose checksums continue from `seed`, where the one its tail stores
    /// does not hold.
    fn extent_node_fault(&self, seed: u32, block: u64, node: &[u8]) -> Option<ReadError> {
        let tail = extent_tail_offset(node, self.block_size);
        let stored = u32::from_le_bytes(
            node[tail..tail + EXTENT_TAIL_LEN]
                .try_into()
                .expect("tail slice is exactly EXTENT_TAIL_LEN bytes"),
        );
        let computed = self.checksummer().crc32c(seed, &node[..tail]);
        check_checksum("extent node", block, stored, computed).err()
    }

    /// What is wrong with the `h_checksum` of the attribute block `block`, read from block
    /// `phys`, where the one it stores does not hold: a crc32c over the whole block with its
    /// own field zeroed, seeded from the filesystem seed folded with the block number as a
    /// 64-bit value.
    fn xattr_block_fault(&self, phys: u64, block: &[u8]) -> Option<ReadError> {
        if block.len() < 20 {
            return None;
        }
        let stored = get_u32(block, XATTR_CHECKSUM_OFFSET);
        let mut zeroed = block.to_vec();
        crate::ondisk::put_u32(&mut zeroed, XATTR_CHECKSUM_OFFSET, 0);
        let computed = recipe::xattr_block(&self.checksummer(), phys, &zeroed);
        check_checksum("xattr block", phys, stored, computed).err()
    }

    /// What the blocks `inode` maps are held to as a read loads them: the inode's number and
    /// the seed their checksums continue from. `None` where the image carries no checksums,
    /// where no reader loaded the inode and so its number is not known, and while a pass over
    /// the whole image holds them itself.
    fn seal_of(&self, inode: &Inode) -> Option<Seal> {
        (self.feature.has_metadata_csum() && !self.whole_pass && inode.number != 0).then(|| Seal {
            number: inode.number,
            seed: recipe::inode_seed(&self.checksummer(), inode.number, inode.generation),
        })
    }

    /// Hold a directory block a read loads to its checksum, where `seal` says what it is held
    /// to: `count_offset` is where a hash-tree index block keeps its entry count, and `None`
    /// for a block of entries. A strict read refuses one that does not hold, and a lenient one
    /// keeps the fault and reads the block as it is.
    fn hold_dir_block(
        &mut self,
        seal: Option<Seal>,
        phys: u64,
        block: &[u8],
        count_offset: Option<usize>,
    ) -> Result<(), ReadError> {
        let Some(seal) = seal else {
            return Ok(());
        };
        let csum = self.checksummer();
        match self.verify_one_dir_block(phys, block, seal.seed, count_offset, &csum) {
            Ok(()) => Ok(()),
            Err(fault) => self.pass_at(fault, seal.number),
        }
    }

    /// Verify the metadata checksums the image carries: the primary superblock, every
    /// group descriptor and its block and inode bitmaps, and every in-use inode with its
    /// extent tree, directory-block tails, and external attribute block, then the
    /// journal superblock's structure.
    ///
    /// Each object's crc32c is recomputed from the bytes on disk and compared to the
    /// field the image stores, so corruption of the filesystem's own metadata is caught
    /// wherever it lies rather than surfacing later as a wrong read.
    ///
    /// This verifies *checksums*. An image carries them under `metadata_csum`, and under
    /// `uninit_bg`, the older scheme, its group descriptors carry a crc16, which is all there
    /// is to verify on such an image. On an ext2 or ext3 image — or any ext4 image with
    /// neither — there is nothing to verify and this is a no-op returning `Ok`: a clean
    /// result here means
    /// "no stored checksum disagreed," not "the image is intact." It is not a
    /// whole-image integrity gate. [`scan`](Self::scan) is that entry point — it reports
    /// structural anomalies and the jbd2 journal superblock's soundness whether or not
    /// the image checksums its metadata.
    ///
    /// # Errors
    ///
    /// [`ReadError::ChecksumMismatch`] on the first object whose stored checksum does
    /// not match its recomputed value; [`ReadError::DirectoryBlocksShared`] where the
    /// directories together claim more blocks than the image holds; other [`ReadError`]
    /// variants if an object cannot be read.
    pub fn verify_checksums(&mut self) -> Result<(), ReadError> {
        self.over_the_whole(Self::verify_every_checksum)
    }

    /// [`verify_checksums`](Self::verify_checksums), while it runs.
    fn verify_every_checksum(&mut self) -> Result<(), ReadError> {
        if !self.feature.has_metadata_csum() {
            for g in 0..self.group_count() {
                let raw = self.group_descriptor_raw(g)?;
                let desc = GroupDescriptor::read_from(&raw, self.desc_size())?;
                if let Some(fault) = self.descriptor_fault(g, &raw, &desc) {
                    return Err(fault);
                }
            }
            return Ok(());
        }
        let csum = self.checksummer();

        // Superblock.
        if let Some(fault) = self.superblock_checksum_fault() {
            return Err(fault);
        }

        // Every group descriptor, then its two bitmap checksums.
        for g in 0..self.group_count() {
            let raw = self.group_descriptor_raw(g)?;
            let desc = GroupDescriptor::read_from(&raw, self.desc_size())?;
            if let Some(fault) = self.descriptor_fault(g, &raw, &desc) {
                return Err(fault);
            }
            self.verify_bitmap_checksums(g, &csum)?;
        }

        // Every in-use inode, taken from the inode bitmaps: its checksum, its extent
        // tree, its directory tails, and its attribute block. Reading the bitmaps rather
        // than assuming inodes run densely from one finds an inode a live filesystem
        // scattered past that range and skips a never-initialized table slot, whose
        // bytes are not an inode to checksum. The examined count is capped at the inodes
        // the source can hold, so a hostile bitmap cannot drive an unbounded loop.
        let max_inodes = self.source_len() / u64::from(self.sb.inode_size.max(128));
        let mut examined = 0u64;
        // The directories' blocks are read to check their tails, so what the directories
        // claim together is held to what the image holds.
        let mut dir_blocks = 0u64;
        'inodes: for g in 0..self.group_count() {
            for n in self.group_in_use_inodes(g)? {
                if examined >= max_inodes {
                    break 'inodes;
                }
                examined += 1;
                let raw = self.inode_raw(n)?;
                let inode = self.parse_inode(n, &raw)?;
                if let Some(fault) = self.inode_checksum_fault(n, &raw) {
                    return Err(fault);
                }
                self.verify_extent_nodes(n, &inode, &csum)?;
                if is_dir(&inode) {
                    let map = self.directory_map(&inode);
                    if let Some(fault) = map.fault
                        && !matches!(fault, ReadError::SizeDisagreesWithMap { .. })
                    {
                        return Err(fault);
                    }
                    if !self.spend_directory_blocks(&mut dir_blocks, map.claimed) {
                        return Err(ReadError::DirectoryBlocksShared { inode: n });
                    }
                    self.verify_directory_checksums(n, &inode, &map.blocks, &csum)?;
                }
                self.verify_xattr_block_checksum(&inode)?;
            }
        }
        // The journal is a structural object, not a checksummed one under the v2 log
        // this crate reads; a malformed journal superblock surfaces as its own error.
        self.journal_superblock()?;
        self.verify_orphan_blocks(&csum)?;
        // The record's own soundness; the state it records is a scan's to report.
        let mut mmp_faults = Vec::new();
        self.collect_mmp_faults(&csum, &mut mmp_faults);
        mmp_faults
            .into_iter()
            .find(|e| !matches!(e, ReadError::MmpInUse { .. }))
            .map_or(Ok(()), Err)
    }

    /// Collect what the multiple-mount protection block says: that the superblock names a
    /// block in the filesystem, that the block carries the record's magic number and, where
    /// the image carries checksums, its checksum, and the sequence it records where that is
    /// not the one a filesystem no host has open records. Without `mmp` there is no such
    /// block and nothing to say.
    fn collect_mmp_faults(&mut self, csum: &Crc32c, faults: &mut Vec<ReadError>) {
        if self.feature.incompat.bits() & INCOMPAT_MMP == 0 {
            return;
        }
        let block = self.sb.mmp_block;
        if block < u64::from(self.sb.first_data_block) || block >= self.sb.blocks_count {
            faults.push(ReadError::OutOfRange {
                what: "multiple-mount protection block",
                index: block,
            });
            return;
        }
        let bytes = match self.block(block) {
            Ok(bytes) => bytes,
            Err(e) => {
                faults.push(e);
                return;
            }
        };
        let record = Mmp::read_from(&bytes);
        if record.magic != MMP_MAGIC {
            faults.push(ReadError::BadMmpBlock { block });
            return;
        }
        if self.feature.has_metadata_csum() {
            let computed = recipe::mmp_block(csum, &bytes);
            if computed != record.checksum {
                faults.push(ReadError::ChecksumMismatch {
                    object: "multiple-mount protection block",
                    index: block,
                    stored: record.checksum,
                    computed,
                });
            }
        }
        if record.sequence != MMP_SEQ_CLEAN {
            faults.push(ReadError::MmpInUse {
                sequence: record.sequence,
            });
        }
    }

    /// The checksummer this image's metadata checksums are built on.
    ///
    /// With `metadata_csum_seed` the seed is the one stored in the superblock, which is what the
    /// filesystem's checksums were computed from even if its UUID has since been
    /// changed. Without it, the seed is derived from the UUID, as ext4 does. A seed named
    /// in [`OpenOptions::csum_seed`] overrides both, for the image whose stored seed and
    /// UUID no longer agree with the checksums it carries.
    fn checksummer(&self) -> Crc32c {
        match self.csum_seed {
            Some(seed) => Crc32c::with_seed(seed),
            None if self.feature.has_csum_seed() => Crc32c::with_seed(self.sb.checksum_seed),
            None => Crc32c::new(&self.sb.uuid),
        }
    }

    /// Verify every block of the orphan file: that it ends in the orphan magic word and,
    /// where the image carries checksums, that its checksum matches. The checksum covers
    /// the block's entry array behind the file's identity and the block's own number, so
    /// two blocks holding the same entries still carry different checksums.
    ///
    /// Without `orphan_file` there is no such file and nothing to check.
    fn verify_orphan_blocks(&mut self, csum: &Crc32c) -> Result<(), ReadError> {
        let mut faults = Vec::new();
        self.collect_orphan_faults(csum, &mut faults);
        faults.into_iter().next().map_or(Ok(()), Err)
    }

    /// Collect the faults in every block of the orphan file, rather than stopping at the
    /// first: a file with two bad blocks yields two. Each block must end in the orphan
    /// magic word and, where the image carries checksums, match its checksum, which
    /// covers the block's entry array behind the file's identity and the block's own
    /// number so two blocks holding the same entries still checksum differently. Without
    /// `orphan_file` there is no such file and nothing to check.
    fn collect_orphan_faults(&mut self, csum: &Crc32c, faults: &mut Vec<ReadError>) {
        if !self.feature.has_orphan_file() {
            return;
        }
        let has_csum = self.feature.has_metadata_csum();
        let ino = self.sb.orphan_file_inum;
        if ino == 0 {
            // The feature promises a file; a superblock naming no inode for it is
            // malformed rather than an empty orphan list.
            faults.push(ReadError::BadOrphanFile);
            return;
        }
        let inode = match self.inode(ino) {
            Ok(inode) => inode,
            Err(e) => {
                faults.push(e);
                return;
            }
        };
        let generation = inode.generation;
        // The orphan file is a fixed array of entry blocks, never sparse, so it cannot
        // span more blocks than the image holds. One that claims to is malformed — and
        // saying so here is what keeps a claimed size from driving the map built below.
        let bound = self.materialized_block_bound();
        if inode.size.div_ceil(self.block_size as u64) > bound {
            faults.push(ReadError::BadOrphanFile);
            return;
        }
        let blocks = match self.data_blocks(&inode) {
            Ok(blocks) => blocks,
            Err(e) => {
                faults.push(e);
                return;
            }
        };
        for phys in blocks {
            // Every block of the orphan file is materialized: it is a fixed array of
            // entry blocks, so a mapping that names none is not a sparse file.
            if phys == 0 {
                faults.push(ReadError::BadOrphanFile);
                continue;
            }
            let block = match self.block(phys) {
                Ok(block) => block,
                Err(e) => {
                    faults.push(e);
                    continue;
                }
            };
            let stored = match read_orphan_tail(&block) {
                Ok(stored) => stored,
                Err(_) => {
                    faults.push(ReadError::BadOrphanFile);
                    continue;
                }
            };
            if !has_csum {
                continue; // no checksums: the magic word is the whole of the format
            }
            let entries = &block[..orphan_entries_len(block.len())];
            let c = recipe::orphan_block(csum, ino, generation, phys, entries);
            if c != stored {
                faults.push(ReadError::ChecksumMismatch {
                    object: "orphan block",
                    index: phys,
                    stored,
                    computed: c,
                });
            }
        }
    }

    /// Verify the checksum tail of every external node in an inode's extent tree.
    /// A tree that fits inline in the inode has no external node, so nothing to do:
    /// the inode's own checksum already covers its root.
    fn verify_extent_nodes(
        &mut self,
        ino: u32,
        inode: &Inode,
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        if !inode.flags.contains(InodeFlags::EXTENTS) {
            return Ok(());
        }
        // Every node in one inode's tree shares a seed.
        let seed = recipe::inode_seed(csum, ino, inode.generation);
        let mut visited = HashSet::new();
        self.verify_extent_subtree(&inode.block, None, seed, &mut visited)
    }

    fn verify_extent_subtree(
        &mut self,
        node: &[u8],
        level: Option<u16>,
        seed: u32,
        visited: &mut HashSet<u64>,
    ) -> Result<(), ReadError> {
        let parsed = parse_node(node)?;
        if !parsed.is_at(level) {
            return Err(ReadError::BadExtentTree);
        }
        let below = parsed.below();
        let ExtentNode::Index { entries, .. } = parsed else {
            return Ok(());
        };
        for idx in entries {
            // A child reached twice is a cyclic or fan-out tree; bound the walk.
            if !visited.insert(idx.leaf) {
                return Err(ReadError::BadExtentTree);
            }
            let child = self.block(idx.leaf)?;
            if let Some(fault) = self.extent_node_fault(seed, idx.leaf, &child) {
                return Err(fault);
            }
            self.verify_extent_subtree(&child, below, seed, visited)?;
        }
        Ok(())
    }

    /// Collect the group-`g` metadata a non-`flex_bg` filesystem places outside the group
    /// it belongs to. Without `flex_bg` each group's block bitmap, inode bitmap, and inode
    /// table must lie within the group's own block range; `flex_bg` is the feature that
    /// permits packing them into the flex head instead, so the check does nothing when it
    /// is set. This is geometry, so it holds on the checksumless ext2 and ext3 images too,
    /// and the pinned `e2fsck` calls a descriptor that places one elsewhere corrupt, "bad block
    /// for block bitmap", and goes on to a backup (observed). The values come from the
    /// descriptor already read; no block is fetched.
    fn collect_metadata_placement_faults(
        &self,
        g: u32,
        desc: &GroupDescriptor,
        faults: &mut Vec<ReadError>,
    ) {
        if self.feature.has_flex_bg() {
            return;
        }
        let bpg = u64::from(self.sb.blocks_per_group);
        if bpg == 0 {
            return;
        }
        // The group spans `blocks_per_group` blocks from its first, and the last group is
        // cut short at the end of the filesystem.
        let start = self.group_start(g);
        let end = start.saturating_add(bpg).min(self.sb.blocks_count);
        let in_group = |block: u64| block >= start && block < end;
        for (what, block) in [
            ("block bitmap", desc.block_bitmap),
            ("inode bitmap", desc.inode_bitmap),
            ("inode table", desc.inode_table),
        ] {
            if !in_group(block) {
                faults.push(ReadError::MetadataOutsideGroup {
                    what,
                    group: g,
                    block,
                });
            }
        }
    }

    /// Verify group `g`'s block-bitmap and inode-bitmap checksums against the values
    /// recorded in its descriptor. Each is a crc32c of the used portion of the bitmap
    /// block seeded from the filesystem seed, stored 32 bits wide under a 64-byte
    /// descriptor and 16 bits wide under a 32-byte one. A bitmap the descriptor marks
    /// uninitialized carries a zero checksum by construction and is not recomputed.
    fn verify_bitmap_checksums(&mut self, g: u32, csum: &Crc32c) -> Result<(), ReadError> {
        let mut faults = Vec::new();
        self.collect_bitmap_faults(g, csum, &mut faults);
        faults.into_iter().next().map_or(Ok(()), Err)
    }

    /// Collect both bitmap faults in group `g`, rather than stopping at the first: a
    /// group whose block bitmap and inode bitmap both fail their checksum yields two
    /// faults, not one. Each is a crc32c of the used portion of the bitmap block seeded
    /// from the filesystem seed, stored 32 bits wide under a 64-byte descriptor and 16
    /// wide under a 32-byte one. A bitmap the descriptor marks uninitialized carries a
    /// zero checksum by construction and is not recomputed.
    fn collect_bitmap_faults(&mut self, g: u32, csum: &Crc32c, faults: &mut Vec<ReadError>) {
        let desc = match self.group_descriptor(g) {
            Ok(desc) => desc,
            Err(e) => {
                faults.push(e);
                return;
            }
        };
        if let Err(fault) = self.block_bitmap_holds(g, &desc, csum) {
            faults.push(fault);
        }
        if let Err(fault) = self.inode_bitmap_holds(g, &desc, csum) {
            faults.push(fault);
        }
    }

    /// Hold the block bitmap of group `g`, whose descriptor is `desc`, to the checksum the
    /// descriptor records of it. One the descriptor marks uninitialized is not read, and one
    /// whose descriptor is a copy's is only read, since the checksum is of the bitmap as it was.
    fn block_bitmap_holds(
        &mut self,
        g: u32,
        desc: &GroupDescriptor,
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        let len = recipe::block_bitmap_len(self.bitmap_bits_per_group());
        self.bitmap_holds(
            g,
            desc,
            BG_BLOCK_UNINIT,
            ("block bitmap", desc.block_bitmap, desc.block_bitmap_csum),
            len,
            csum,
        )
    }

    /// Hold the inode bitmap of group `g`, whose descriptor is `desc`, to the checksum the
    /// descriptor records of it. One the descriptor marks uninitialized is not read, and one
    /// whose descriptor is a copy's is only read, since the checksum is of the bitmap as it was.
    fn inode_bitmap_holds(
        &mut self,
        g: u32,
        desc: &GroupDescriptor,
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        let len = recipe::inode_bitmap_len(self.sb.inodes_per_group);
        self.bitmap_holds(
            g,
            desc,
            BG_INODE_UNINIT,
            ("inode bitmap", desc.inode_bitmap, desc.inode_bitmap_csum),
            len,
            csum,
        )
    }

    /// What [`block_bitmap_holds`](Self::block_bitmap_holds) and
    /// [`inode_bitmap_holds`](Self::inode_bitmap_holds) each ask of one bitmap: `bitmap` is what
    /// it is called, the block it is in and the checksum the descriptor records, `uninit` the
    /// flag that marks it uninitialized, and `len` how many of its bytes the checksum covers.
    fn bitmap_holds(
        &mut self,
        g: u32,
        desc: &GroupDescriptor,
        uninit: u16,
        bitmap: (&'static str, u64, u32),
        len: usize,
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        let (object, block, stored) = bitmap;
        if self.is_earlier(g) {
            return self.block(block).map(|_| ());
        }
        if desc.flags & uninit != 0 {
            return Ok(());
        }
        let bmp = self.block(block)?;
        let computed = recipe::bitmap(csum, &bmp[..len.min(bmp.len())]);
        let wide = self.desc_size() >= GroupDescriptor::SIZE_64;
        check_checksum(
            object,
            u64::from(g),
            stored,
            if wide { computed } else { computed & 0xffff },
        )
    }

    /// Verify the tail checksum of every block of directory inode `ino`. A block of
    /// entries carries a twelve-byte tail whose crc32c covers the block up to it; a
    /// hash-tree index block carries an eight-byte tail covering its in-use entries
    /// followed by the tail with its checksum field zeroed. Both are seeded from the
    /// filesystem seed folded with the directory's number and generation. `blocks` is the
    /// directory's map.
    fn verify_directory_checksums(
        &mut self,
        ino: u32,
        inode: &Inode,
        blocks: &[u64],
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        let mut faults = Vec::new();
        self.collect_directory_faults(ino, inode, blocks, csum, &mut faults);
        faults.into_iter().next().map_or(Ok(()), Err)
    }

    /// Collect the tail-checksum faults in every block of directory inode `ino`, rather
    /// than stopping at the first: a directory with two corrupt blocks yields two.
    ///
    /// A directory's blocks fall into three roles, each with its own checksum tail: the
    /// root (always logical block 0), the interior index nodes, and the leaves that hold
    /// the names. The roles are found by following the index down from the root, not by
    /// position, so a tree another tool grew leaves-first is read the same as one this
    /// crate wrote.
    ///
    /// Each *physical* block is checked once, as [`scan_extent_node`](Self::scan_extent_node)
    /// and [`scan_indirect`](Self::scan_indirect) also do: a block's tail checksum is a
    /// property of that block and the directory that owns it, so a map naming one block
    /// from many logical offsets — which only a crafted image does — would otherwise
    /// report the same verdict once per offset.
    fn collect_directory_faults(
        &mut self,
        ino: u32,
        inode: &Inode,
        blocks: &[u64],
        csum: &Crc32c,
        faults: &mut Vec<ReadError>,
    ) {
        let indexed = inode.flags.contains(InodeFlags::INDEX);
        let base = recipe::inode_seed(csum, ino, inode.generation);
        let (root_indexed, interior) = match self.directory_index_layout(blocks, indexed) {
            Ok(layout) => layout,
            Err(e) => {
                faults.push(e);
                return;
            }
        };

        let mut checked = HashSet::new();
        for (logical, &phys) in blocks.iter().enumerate() {
            // A directory has no holes: every logical block is materialized. A zero here
            // is a mapping that names none, and there is no block to check.
            if phys == 0 {
                continue;
            }
            // One verdict per block, taken at the first logical offset naming it.
            if !checked.insert(phys) {
                continue;
            }
            let logical = logical as u64;
            let block = match self.block(phys) {
                Ok(block) => block,
                Err(e) => {
                    faults.push(e);
                    continue;
                }
            };
            let count_offset = index_count_offset(logical, root_indexed, &interior);
            if let Err(e) = self.verify_one_dir_block(phys, &block, base, count_offset, csum) {
                faults.push(e);
            }
        }
    }

    /// The index layout of a directory: whether its logical block 0 is a hash-tree
    /// root, and which of its logical blocks are interior index nodes.
    ///
    /// A hash tree's blocks fall into three roles — the root (always block 0), the
    /// interior index nodes, and the leaves — and these are not positional. In a tree a
    /// kernel grew or `e2fsck -D` rebuilt, the interior nodes are at high logical blocks and
    /// the low ones are leaves (observed); this crate's own writer places them right after the
    /// root. Following the root's index pointers
    /// down its `indirect_levels` levels names the interior nodes wherever they sit, so
    /// the two layouts read the same.
    ///
    /// `blocks` is the directory's logical-to-physical map. A child naming a block
    /// outside it, naming block 0, or already seen is ignored, so a malformed or cyclic
    /// index cannot drive this past the directory's own blocks and each is read at most
    /// once. A directory without the index flag, or one whose first block is a hole,
    /// has no interior nodes and every block is treated as leaf entries.
    fn directory_index_layout(
        &mut self,
        blocks: &[u64],
        indexed: bool,
    ) -> Result<(bool, HashSet<u64>), ReadError> {
        let mut interior = HashSet::new();
        if !indexed {
            return Ok((false, interior));
        }
        // Block 0 is the root. A directory flagged indexed whose first block is a hole
        // has no readable root to follow.
        let Some(root_phys) = blocks.first().copied().filter(|&b| b != 0) else {
            return Ok((false, interior));
        };
        let Some(root) = self.index_node(root_phys)? else {
            return Ok((true, interior));
        };
        let levels = match read_dx_root_info(&root) {
            Ok((_, levels)) => levels,
            // A root too short to hold its info is not a tree to walk; block 0 is still
            // its root, with no interior nodes below it.
            Err(_) => return Ok((true, interior)),
        };
        // Descend `levels` levels from the root, following each index block's child
        // pointers. The blocks reached along the way are the interior nodes; the ones a
        // further level down are the leaves, so they are not collected.
        let mut frontier = vec![0u64];
        for _ in 0..levels {
            let mut next = Vec::new();
            for &logical in &frontier {
                let Some(phys) = blocks.get(logical as usize).copied().filter(|&b| b != 0) else {
                    continue;
                };
                let Some(block) = self.index_node(phys)? else {
                    continue;
                };
                let count_offset = if logical == 0 {
                    DX_ROOT_COUNT_OFFSET
                } else {
                    DX_NODE_COUNT_OFFSET
                };
                // A block whose count is malformed contributes no children; its bad
                // tail is caught by the checksum pass that follows.
                let Ok(entries) = read_dx_entries(&block, count_offset) else {
                    continue;
                };
                for entry in entries {
                    let child = u64::from(entry.block);
                    // Block 0 is the root, never a child; an out-of-range or repeated
                    // child is a malformed or cyclic pointer. Skipping all three bounds
                    // the walk and visits each block at most once.
                    if child != 0 && (child as usize) < blocks.len() && interior.insert(child) {
                        next.push(child);
                    }
                }
            }
            frontier = next;
        }
        Ok((true, interior))
    }

    /// Block `phys`, where an index is followed through it, or `None` where the image does not
    /// hold it: it leads to no node, and what reads the directory's blocks answers for it.
    fn index_node(&mut self, phys: u64) -> Result<Option<Vec<u8>>, ReadError> {
        match self.block(phys) {
            Ok(block) => Ok(Some(block)),
            Err(e) if e.is_source() => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// Verify one directory block's tail checksum. `count_offset` is `Some` for a
    /// hash-tree index block (the offset its entry count sits at) and `None` for a block
    /// of entries. `base` is the seed already folded with the directory's number and
    /// generation.
    fn verify_one_dir_block(
        &self,
        phys: u64,
        block: &[u8],
        base: u32,
        count_offset: Option<usize>,
        csum: &Crc32c,
    ) -> Result<(), ReadError> {
        let Some((stored, covered)) = dir_block_checksum(block, count_offset)? else {
            return Ok(());
        };
        let computed = covered.iter().fold(base, |c, part| csum.crc32c(c, part));
        check_checksum("directory block", phys, stored, computed)
    }

    /// Verify the `h_checksum` of an inode's external attribute block, if it has one.
    /// The checksum is a crc32c over the whole block with its own field zeroed, seeded
    /// from the filesystem seed folded with the block number as a 64-bit value. An inode
    /// with no external attribute block has nothing to check; the inline attribute
    /// region is covered by the inode's own checksum instead.
    fn verify_xattr_block_checksum(&mut self, inode: &Inode) -> Result<(), ReadError> {
        let phys = inode.file_acl;
        if phys == 0 {
            return Ok(());
        }
        let block = self.block(phys)?;
        self.xattr_block_fault(phys, &block).map_or(Ok(()), Err)
    }

    /// Scan the whole image and collect every deviation as an [`Anomaly`], reporting
    /// rather than rejecting: the lenient counterpart to the fail-fast accessors.
    ///
    /// The scan walks the superblock, every group descriptor and its bitmap checksums,
    /// and every in-use inode with its extent tree, directory-block tails, and external
    /// attribute block, plus the journal superblock — checking each metadata checksum
    /// the image carries and the bounds of every reference it follows. It holds each name
    /// of an indexed directory to the leaf its hash leads to, and reports what a journal
    /// replay could not apply or skipped, or would where the journal is left as it is, and the
    /// state the last driver left the filesystem in. Where a replayed journal holds a superblock
    /// of its own, what is wrong with the one on disk is reported beside what is wrong with
    /// the one that replaces it.
    ///
    /// What parts of the filesystem say of each other is held together as well, with or
    /// without checksums: each bitmap to the counts beside it and to the filesystem's own
    /// structures, each directory's entries to the inodes they name and its size to the blocks
    /// it maps, and each inode in use to the entries that name it. One account it does not
    /// hold is which file each block belongs to, so two files mapping one block, or a file
    /// mapping a block its bitmap marks free, is a checker's to find.
    ///
    /// It never stops at
    /// the first finding and, like every read, never panics on malformed input. Apply a
    /// [`ReadPolicy`] threshold to the result with [`ScanReport::has_fatal`].
    ///
    /// Every allocation the scan makes is bounded by the bytes the source actually holds,
    /// not by a count an image claims: the objects walked are capped at the groups and
    /// inodes the source can physically hold, each metadata block is read once, and the
    /// findings themselves stop at [`Limits::max_findings`] with
    /// [`ScanReport::is_truncated`] recording that they did. That is what makes this the
    /// path to point at an image that may have been built to be hostile.
    ///
    /// It is of the image as it stands, whatever [`BadRanges`](crate::BadRanges) the reader was
    /// opened with, and says so in
    /// [`bad_ranges_unasked`](crate::ScanReport::bad_ranges_unasked).
    #[must_use]
    pub fn scan(&mut self) -> ScanReport {
        let report = self.over_the_whole(Self::scan_whole);
        report.leaving(&self.listed)
    }

    /// [`scan`](Self::scan), while it runs.
    fn scan_whole(&mut self) -> ScanReport {
        let mut anomalies = Findings::new(self.limits.max_findings);
        let has_csum = self.feature.has_metadata_csum();
        let csum = self.checksummer();

        // Bound the walk by the length the source reports, so a count field a bit-flip
        // inflated cannot drive a loop past the end of it.
        let source_len = self.source_len();
        // And say so where the filesystem is longer than that.
        if let Some(fault) = self.source_short_fault() {
            anomalies.push(fault.anomaly());
        }

        // An `incompat` feature the reader does not follow taints the whole image: it may
        // change the layout of the structures walked below, so it is reported first. A
        // strict open would have refused it, so this is what a lenient scan surfaces in
        // its place.
        let unsupported = unsupported_incompat(self.feature.incompat);
        if unsupported != 0 {
            anomalies.push(ReadError::UnsupportedIncompat { bits: unsupported }.anomaly());
        }
        for fault in self.superblock_faults() {
            anomalies.push(fault.anomaly());
        }
        self.scan_first_superblock(&mut anomalies);
        // A journal that could not be replayed, and copies a replay skipped. Both were found
        // at open, where a strict read would have refused them.
        match self.journal.as_deref().map(|j| &j.outcome) {
            None => {}
            Some(Outcome::Replayed { skipped, home, .. }) => {
                for fault in skipped {
                    anomalies.push(fault.anomaly());
                }
                for fault in home {
                    let mut anomaly = fault.anomaly();
                    anomaly.detail = format!(
                        "{}, in the superblock on disk, which the journal holds another copy of",
                        anomaly.detail
                    );
                    anomalies.push(anomaly);
                }
            }
            Some(Outcome::NotReplayed(fault)) => anomalies.push(fault.anomaly()),
            // The one record of the unclean shutdown, and it says what the read leaves
            // unapplied, as btrfs's does for a log tree it leaves unread.
            Some(Outcome::AsOnDisk) => anomalies.push(Anomaly {
                detail: format!(
                    "{}; what is read here is each block as its home holds it, without the \
                     committed transactions its journal holds",
                    crate::finding::NOT_CLEANLY_UNMOUNTED
                ),
                ..ReadError::NeedsRecovery.anomaly()
            }),
        }
        // A journal left unreplayed was not read at open, so what a recovery of it would meet
        // is asked here: whether there is one, and whether its log holds together. A record
        // that is damaged or names what the format does not define is malformed, so what is left
        // to be unsupported is a sound log in a form this reader does not replay, which is no
        // fault of the image's.
        if self.reads_as_on_disk() {
            match self.plan_replay() {
                Ok(replay) => {
                    for skipped in &replay.skipped {
                        anomalies.push(ReadError::from(*skipped).anomaly());
                    }
                }
                Err(ReadError::JournalUnsupported { .. }) => {}
                Err(fault) => anomalies.push(fault.anomaly()),
            }
        }
        // Which of two hashes a name in an index has, where the superblock says it is both.
        let both = HashSignedness::SIGNED_FLAG | HashSignedness::UNSIGNED_FLAG;
        if self.sb.flags & both == both {
            anomalies.push(ReadError::HashSignednessContradicted.anomaly());
        }
        // How the last driver to have the filesystem put it down, as the superblock on disk
        // records it.
        for state in self.left_state() {
            anomalies.push(state.anomaly());
        }
        if let Some(error) = self.journal_error() {
            anomalies.push(error.anomaly());
        }

        // Superblock checksum.
        if let Some(fault) = self.superblock_checksum_fault() {
            anomalies.push(fault.anomaly());
        }

        // Every group descriptor: that it reads, and its checksum. The group count is
        // capped at the groups the source can physically hold.
        let groups = self.groups_in_reach();
        let desc_size = self.desc_size();
        // The groups whose descriptors mark their inodes uninitialized, where a feature gives
        // the flag its meaning: a directory entry naming an inode in one is reported.
        let mut uninit_groups = HashSet::new();
        // The groups read from a copy of the descriptor table.
        let mut from_copies = 0u32;
        for g in 0..groups {
            if anomalies.is_full() {
                break;
            }
            let raw = match self.group_descriptor_raw(g) {
                Err(e) => {
                    anomalies.push(e.anomaly());
                    continue;
                }
                Ok(raw) => raw,
            };
            match GroupDescriptor::read_from(&raw, desc_size) {
                Err(e) => anomalies.push(ReadError::Parse(e).anomaly()),
                Ok(desc) => {
                    // Placement is geometry, not checksums: it is checked on every image,
                    // including the checksumless ext2 and ext3 ones whose every group must
                    // hold its own metadata.
                    let mut placement = Vec::new();
                    self.collect_metadata_placement_faults(g, &desc, &mut placement);
                    for e in &placement {
                        anomalies.push(e.anomaly());
                    }
                    let uninit = desc.flags & (BG_INODE_UNINIT | BG_BLOCK_UNINIT);
                    if uninit != 0 && !self.uninit_flags_apply() {
                        anomalies.push(
                            ReadError::UninitFlagWithoutFeature {
                                group: g,
                                flags: uninit,
                            }
                            .anomaly(),
                        );
                    }
                    let earlier = self.is_earlier(g);
                    from_copies += u32::from(earlier);
                    if desc.flags & BG_INODE_UNINIT != 0 && self.uninit_flags_apply() && !earlier {
                        uninit_groups.insert(g);
                    }
                    if let Some(fault) = self.descriptor_fault(g, &raw, &desc) {
                        anomalies.push(fault.anomaly());
                    }
                    if has_csum {
                        let mut faults = Vec::new();
                        self.collect_bitmap_faults(g, &csum, &mut faults);
                        for e in &faults {
                            anomalies.push(anomaly_in_bitmap(e, g, Category::Bitmap));
                        }
                    }
                }
            }
        }

        if from_copies > 0 {
            anomalies.push(self.descriptors_from_copies(from_copies));
        }

        // What is in use, by the bitmaps, against what the descriptors count and what the
        // filesystem itself holds. Checked whether or not the image carries checksums, which
        // say that a bitmap is the one written and not that it is right.
        let structures = self.scan_allocation(groups, has_csum, &mut anomalies);

        // Every in-use inode, taken from the inode bitmaps: that it reads, its checksum,
        // and its block mapping. Reading the bitmaps rather than assuming inodes run
        // densely from one finds an inode a live filesystem scattered past that range
        // and skips a never-initialized table slot, which is not an inode to read. The
        // examined count is capped at the inodes the source can hold.
        let max_inodes = source_len / u64::from(self.sb.inode_size.max(128));
        // One visited set for the whole scan: a metadata block belongs to a single
        // structure, so an external extent or indirect node read once is never read
        // again, and a crafted or cyclic tree cannot fan the walk out without bound.
        let mut visited = HashSet::new();
        // The index leaves already held to their ranges, for the same reason across
        // directories: a block map can name one leaf from every slot of every directory, and
        // each leaf costs a hash of every name in it.
        let mut judged = HashSet::new();
        // The root is in use on every filesystem, so a flag hiding its group hides the tree.
        if uninit_groups.contains(&((ROOT_INO - 1) / self.sb.inodes_per_group.max(1))) {
            anomalies.push(anomaly_at_inode(
                &ReadError::InodeInUninitGroup { inode: ROOT_INO },
                ROOT_INO,
            ));
        }
        // The blocks the directories walked so far claim, against the blocks the image holds.
        let mut dir_blocks = 0u64;
        let mut outspent = false;
        let mut examined = 0u64;
        // The same physical bound the descriptor loop uses. A group past it has no
        // bitmap block inside the source, so every iteration could only record that the
        // bitmap is unreadable — and a superblock claiming `u32::MAX` groups would turn
        // that into billions of anomalies, which is an allocation driven by a claimed
        // count rather than by the bytes that exist. The `examined` cap below cannot
        // stand in for this one: it is only reached once a group yields an inode, and a
        // group whose bitmap does not read yields none.
        // Every inode bitmap is read before any inode is walked, so a directory entry can
        // be held to the bitmap of whichever group the inode it names is in. A bitmap that
        // does not read is reported where the walk reaches its group.
        let mut inode_use = InodeUse::new(self.sb.inodes_per_group);
        let mut bitmap_faults = HashMap::new();
        for g in 0..groups {
            if anomalies.is_full() {
                break;
            }
            match self.inodes_marked(g) {
                Ok((numbers, padded)) => {
                    self.scan_inodes_in_use(g, &numbers, padded, &mut anomalies);
                    inode_use.push(Some(&numbers));
                }
                Err(e) => {
                    inode_use.push(None);
                    bitmap_faults.insert(g, e);
                }
            }
        }
        let scanned = ScannedInodes {
            uninit_groups: &uninit_groups,
            in_use: &inode_use,
        };
        let mut parentage = Parentage {
            named: HashSet::from([ROOT_INO]),
            references: References::new(self.sb.inodes_per_group),
            half: HashMap::new(),
            types: FileTypes::default(),
        };
        'inodes: for g in 0..groups {
            if examined >= max_inodes {
                parentage.references.whole = false;
                break;
            }
            // A report already at its cap collects nothing more, so the walk stops here
            // rather than going on for findings it would discard.
            if anomalies.is_full() {
                break;
            }
            if let Some(e) = bitmap_faults.remove(&g) {
                parentage.references.whole = false;
                anomalies.push(anomaly_in_bitmap(&e, g, Category::Bitmap));
                continue;
            }
            // How many of the group's inodes are directories, and whether each one was read: one
            // that was not may be a directory, so the count is held to nothing then.
            let (mut directories, mut all_read) = (0u32, true);
            for n in inode_use.numbers(g) {
                if examined >= max_inodes {
                    parentage.references.whole = false;
                    break 'inodes;
                }
                // The walk stops at the cap between inodes rather than mid-inode, so a
                // report holds either the whole of what an inode had to say or none of it.
                // Within one inode the accumulator is what bounds the collection: it drops
                // what would exceed the cap, so the memory a scan holds never runs past the
                // report it will produce.
                if anomalies.is_full() {
                    break 'inodes;
                }
                examined += 1;
                let raw = match self.inode_raw(n) {
                    Err(e) => {
                        parentage.references.whole = false;
                        all_read = false;
                        anomalies.push(anomaly_at_inode(&e, n));
                        continue;
                    }
                    Ok(raw) => raw,
                };
                match self.parse_inode(n, &raw) {
                    Err(e) => anomalies.push(anomaly_at_inode(&e, n)),
                    Ok(inode) => {
                        if let Some(fault) = self.inode_checksum_fault(n, &raw) {
                            anomalies.push(fault.anomaly());
                        }
                        // What the inode's own bytes say against what the superblock's
                        // feature words promise. Checked on every image, checksums or not:
                        // it is a disagreement between two fields, not a corruption a
                        // checksum would catch.
                        self.scan_feature_coherence(n, &inode, &mut anomalies);
                        if let Some(fault) = self.meaningless_field(n, &inode, &raw) {
                            anomalies.push(fault.anomaly());
                        }
                        // An inode in use is one of the seven kinds of file, and the root
                        // is a directory. The inodes below the first ordinary one are the
                        // format's own, most of them unused and recording no type.
                        let file_type = inode.mode & 0o170000;
                        if (n == ROOT_INO || n >= self.sb.first_ino)
                            && !names_a_file_type(inode.mode)
                        {
                            anomalies.push(
                                ReadError::BadInodeType {
                                    inode: n,
                                    file_type,
                                }
                                .anomaly(),
                            );
                        } else if n == ROOT_INO && !is_dir(&inode) {
                            anomalies.push(ReadError::RootNotADirectory { file_type }.anomaly());
                        }
                        let AttributesScanned {
                            block_unread: xattr_block_unread,
                            value_clusters,
                        } = self.scan_stored_values(n, &inode, &mut anomalies);
                        if inode.file_acl != 0 && !xattr_block_unread {
                            let blocks = &mut parentage.references.attribute_blocks;
                            *blocks.entry(inode.file_acl).or_default() += 1;
                        }
                        directories += u32::from(is_dir(&inode));
                        self.scan_inode_map(
                            n,
                            &inode,
                            has_csum,
                            &csum,
                            &structures,
                            value_clusters,
                            &mut visited,
                            &mut anomalies,
                        );
                        // A directory's content is walked block by block, so what the
                        // directories claim together is held to what the image holds. A
                        // directory has no holes and no block belongs to two, so on a sound
                        // filesystem the sum cannot pass it. The directory that passes it is
                        // walked and reported, and no directory after it: a block map can
                        // make every directory claim every block, and walking each would cost
                        // directories times blocks. So the walk costs at most twice the
                        // blocks the image holds.
                        let map = (is_dir(&inode) && !outspent).then(|| self.directory_map(&inode));
                        if is_dir(&inode)
                            && map.as_ref().is_none_or(|map| {
                                map.fault.as_ref().is_some_and(|fault| {
                                    !matches!(fault, ReadError::SizeDisagreesWithMap { .. })
                                })
                            })
                        {
                            parentage.references.whole = false;
                        }
                        if let Some(map) = &map {
                            if !self.spend_directory_blocks(&mut dir_blocks, map.claimed) {
                                outspent = true;
                                anomalies
                                    .push(ReadError::DirectoryBlocksShared { inode: n }.anomaly());
                            }
                            // A map that does not read is named by the walk of it above.
                            // Under checksums this is the pass over the directory's blocks as
                            // well, which says that it could not be made whole.
                            if let Some(fault) = &map.fault
                                && (has_csum
                                    || matches!(fault, ReadError::SizeDisagreesWithMap { .. }))
                            {
                                anomalies.push(anomaly_in_mapping(fault, n, Category::Directory));
                            }
                            // A directory entry whose name a real filesystem could not hold, or
                            // whose inode the filesystem does not have, is a structural fault
                            // whether or not the image carries checksums, so both are checked
                            // outside the `has_csum` block below.
                            self.scan_dirents(
                                n,
                                &inode,
                                map,
                                has_csum,
                                scanned,
                                &mut parentage,
                                &mut anomalies,
                            );
                            // Whether the index leads to every name the directory holds, which
                            // is what a lookup through it relies on.
                            self.scan_index(n, &inode, map, &mut judged, &mut anomalies);
                        }
                        if let Ok(Some(fault @ ReadError::SizeDisagreesWithMap { .. })) =
                            self.file_size_fault(&inode)
                        {
                            anomalies.push(anomaly_at_inode(&fault, n));
                        }
                        if has_csum {
                            let mut faults = Vec::new();
                            if let Some(map) = &map {
                                self.collect_directory_faults(
                                    n,
                                    &inode,
                                    &map.blocks,
                                    &csum,
                                    &mut faults,
                                );
                            }
                            for e in &faults {
                                anomalies.push(anomaly_in_mapping(e, n, Category::Directory));
                            }
                            if !xattr_block_unread
                                && let Err(e) = self.verify_xattr_block_checksum(&inode)
                            {
                                anomalies.push(anomaly_in_mapping(&e, n, Category::Xattr));
                            }
                        }
                    }
                }
            }
            if all_read
                && let Ok(desc) = self.group_descriptor(g)
                && desc.used_dirs_count != directories
                && !self.is_earlier(g)
            {
                anomalies.push(
                    ReadError::GroupCount {
                        group: g,
                        what: "directories",
                        recorded: desc.used_dirs_count,
                        counted: directories,
                    }
                    .anomaly(),
                );
            }
        }

        if parentage.references.whole && !anomalies.is_full() {
            self.scan_references(&inode_use, &parentage.references, &mut anomalies);
        }

        // The journal of a filesystem that asks for no recovery: a superblock of its own that
        // does not read or hold together, and a log holding transactions all the same. One
        // that asks for recovery had its journal read at open, and what that found is
        // reported above.
        if self.needs_recovery {
            if let Err(e) = self.journal_superblock() {
                anomalies.push(e.anomaly());
            }
            if let Ok(inode) = self.inode(self.sb.journal_inum)
                && let Some(fault) = Self::journal_unlinked(&inode)
            {
                anomalies.push(fault.anomaly());
            }
        } else if let Some(fault) = self.journal_at_rest_fault() {
            let mut anomaly = fault.anomaly();
            // A fault of the journal's own record is the journal's, wherever its checksum or
            // block reference would otherwise be filed. A source that failed under the read
            // says nothing of the journal, and stays the source's.
            if anomaly.category != Category::Source {
                anomaly.category = Category::Journal;
            }
            anomalies.push(anomaly);
        }

        // What the open went past to read the journal of a filesystem it replayed. Where the
        // replay left it as it was, the scan has met it again and it is reported above.
        if let Some(Outcome::Replayed { planned_past, .. }) =
            self.journal.as_deref().map(|j| &j.outcome)
        {
            for past in planned_past {
                if anomalies.any(|met| met.detail == past.detail) {
                    continue;
                }
                let mut anomaly = past.clone();
                anomaly.detail = format!(
                    "{}, in the home blocks the journal is read from, before what it holds is \
                     applied",
                    anomaly.detail
                );
                anomalies.push(anomaly);
            }
        }

        // The orphan file: its blocks' magic words always, and their checksums when the
        // image carries them. Its length is fixed by the file itself rather than by any
        // per-inode claim, so it is walked whatever the inode loop found.
        let mut orphan_faults = Vec::new();
        self.collect_orphan_faults(&csum, &mut orphan_faults);
        let orphan_ino = self.sb.orphan_file_inum;
        for e in &orphan_faults {
            anomalies.push(anomaly_in_mapping(e, orphan_ino, Category::Orphan));
        }

        // The multiple-mount protection block, and what it records.
        let mut mmp_faults = Vec::new();
        self.collect_mmp_faults(&csum, &mut mmp_faults);
        for e in &mmp_faults {
            anomalies.push(e.anomaly());
        }

        anomalies.into_report(self.block_size as u32)
    }

    /// Report, of a filesystem opened by a copy of its superblock, that it was, and what is wrong
    /// with the first one, where something is.
    fn scan_first_superblock(&mut self, out: &mut Findings<Anomaly>) {
        let Some(copy) = self.superblock_copy() else {
            return;
        };
        let read_by = ReadError::ReadByCopy {
            offset: copy.offset,
            group: copy.group,
        };
        out.push(read_by.anomaly());
        if let Some(unread) = self.by_copy.as_ref().and_then(|by| by.journal.as_ref()) {
            out.push(unread.anomaly());
        }
        let first = self
            .read_home(FIRST_SUPERBLOCK, SuperBlock::SIZE)
            .and_then(|bytes| {
                let (sb, feature, _) = Self::checked_superblock(&bytes)?;
                if feature.has_metadata_csum() {
                    check_checksum("superblock", 0, sb.checksum, superblock_checksum(&bytes))?;
                }
                Ok(sb.uuid)
            });
        match first {
            Ok(uuid) if uuid == self.sb.uuid => {}
            Ok(_) => out.push(Anomaly {
                detail: "the first superblock is another filesystem's".to_string(),
                ..ReadError::Parse(ParseError::InvalidField {
                    structure: "superblock",
                    field: "s_uuid",
                    value: 0,
                })
                .anomaly()
            }),
            Err(fault) => {
                let mut anomaly = fault.anomaly();
                anomaly.detail = format!("{}, in the first superblock", anomaly.detail);
                out.push(anomaly);
            }
        }
    }

    /// That `groups` groups' descriptors are read from a copy of the table: a fault of the first
    /// table's where it has checksums and they do not hold, and how the filesystem is read where
    /// it has none.
    fn descriptors_from_copies(&self, groups: u32) -> Anomaly {
        let checked = self.descriptors_have_checksums();
        let why = if checked {
            "the ones the first table holds do not hold to their checksum"
        } else {
            "a descriptor has no checksum here, so the ones the first table holds cannot be \
             told from what was written over them"
        };
        Anomaly {
            severity: if checked {
                Severity::Integrity
            } else {
                Severity::Conformance
            },
            category: Category::GroupDescriptor,
            location: Location::default(),
            detail: format!(
                "the descriptors of {groups} of {} block groups are read from a copy, whose \
                 flags, counts and bitmap checksums are those of when it was written: {why}",
                self.group_count()
            ),
        }
    }

    /// Where the source ends before the filesystem's last block. `e2fsck` 1.47.0 calls a block
    /// count past the device's end an inconsistency it cannot repair (observed: `-p` exits 4),
    /// whatever the blocks past the end hold, so a read that does not reach them is held to it
    /// too.
    fn source_short_fault(&self) -> Option<ReadError> {
        let held = self.source_len() / self.block_size as u64;
        (self.sb.blocks_count > held).then_some(ReadError::SourceTooShort {
            blocks: self.sb.blocks_count,
            held,
        })
    }

    /// What is wrong with the superblock that stops a checker opening it, whatever its journal
    /// holds: a feature this reader does not follow, a checksum that does not hold, and the
    /// [`superblock_faults`](Self::superblock_faults) in a field the open rests on.
    ///
    /// Observed, over a home superblock damaged in one field and a journal carrying a sound
    /// one: the pinned `e2fsck` opens none of these, and stops or goes on from a backup copy.
    /// It recovers the journal over a home copy that is only stale, one that holds back more
    /// blocks than its bound, and one naming two ways to keep a descriptor table, and calls
    /// what is left clean. It does the same over one that reserves more descriptor blocks than
    /// its bound where the filesystem is one block group, and takes a backup copy where it is
    /// more.
    fn superblock_opening_faults(&self) -> Vec<ReadError> {
        let unsupported = unsupported_incompat(self.feature.incompat);
        let one_group = self.group_count() == 1;
        let recovered = |field: &str| match field {
            "s_r_blocks_count" | "s_feature_incompat" => true,
            "s_reserved_gdt_blocks" => one_group,
            _ => false,
        };
        (unsupported != 0)
            .then_some(ReadError::UnsupportedIncompat { bits: unsupported })
            .into_iter()
            .chain(self.superblock_checksum_fault())
            .chain(self.superblock_faults().into_iter().filter(|fault| {
                !matches!(
                    fault,
                    ReadError::Parse(ParseError::InvalidField { field, .. }) if recovered(field)
                )
            }))
            .collect()
    }

    /// The superblock's fields no read here follows and a driver does, held to the bounds the
    /// pinned `e2fsck` holds them to before it looks at anything else (observed, each a value
    /// either side of the bound): past one, it calls the superblock corrupt or names a feature
    /// the filesystem does not have.
    fn superblock_faults(&self) -> Vec<ReadError> {
        let sb = &self.sb;
        let bigalloc = self.feature.ro_compat.bits() & RO_COMPAT_BIGALLOC != 0;
        // Without `bigalloc` a cluster is a block, and each field is the block's.
        let clusters = !bigalloc
            && (sb.log_cluster_size != sb.log_block_size
                || sb.clusters_per_group != sb.blocks_per_group);
        let has_journal = self.feature.has_journal();
        let external = get_u32(&self.sb_raw, JOURNAL_DEVICE_OFFSET) != 0;
        let named = sb.journal_inum != 0;
        let journal_misnamed = named != has_journal && !(has_journal && external);
        // A journal on another device is named by that device's identifier, and one in the
        // filesystem by its inode.
        let uuid = (0..4)
            .map(|word| get_u32(&self.sb_raw, JOURNAL_UUID_OFFSET + word * 4))
            .find(|&word| word != 0)
            .unwrap_or(0);
        let uuid_misplaced = uuid != 0 && (named || !has_journal);
        let faults = [
            // Two revisions are defined.
            (sb.rev_level > 1, "s_rev_level", u64::from(sb.rev_level)),
            // One checksum algorithm is defined.
            (
                self.feature.has_metadata_csum() && sb.checksum_type != 1,
                "s_checksum_type",
                u64::from(sb.checksum_type),
            ),
            // Half the filesystem is the most held back for the super-user.
            (
                sb.r_blocks_count > sb.blocks_count / 2,
                "s_r_blocks_count",
                sb.r_blocks_count,
            ),
            // One block of the resize inode's map names every block set aside.
            (
                usize::from(sb.reserved_gdt_blocks) > self.block_size / 4,
                "s_reserved_gdt_blocks",
                u64::from(sb.reserved_gdt_blocks),
            ),
            (
                clusters && sb.log_cluster_size != sb.log_block_size,
                "s_log_cluster_size",
                u64::from(sb.log_cluster_size),
            ),
            (
                clusters && sb.clusters_per_group != sb.blocks_per_group,
                "s_clusters_per_group",
                u64::from(sb.clusters_per_group),
            ),
            (
                sb.log_groups_per_flex > 31,
                "s_log_groups_per_flex",
                u64::from(sb.log_groups_per_flex),
            ),
            // Two ways to keep a descriptor table that grows, of which a filesystem has one:
            // blocks set aside beside it, or a table in pieces.
            (
                self.feature.incompat.contains(Incompat::META_BG)
                    && self.feature.compat.contains(Compat::RESIZE_INODE),
                "s_feature_incompat",
                u64::from(sb.feature_incompat),
            ),
            // A journal is there where `has_journal` says so, and named by nothing else.
            (
                journal_misnamed,
                "s_journal_inum",
                u64::from(sb.journal_inum),
            ),
            (uuid_misplaced, "s_journal_uuid", u64::from(uuid)),
        ];
        faults
            .into_iter()
            .filter(|(wrong, ..)| *wrong)
            .map(|(_, field, value)| {
                ReadError::Parse(ParseError::InvalidField {
                    structure: "superblock",
                    field,
                    value,
                })
            })
            .collect()
    }

    /// The first field of inode `ino`, whose bytes are `raw`, that holds a value and has no
    /// meaning there. See [`ReadError::MeaninglessField`].
    ///
    /// The fields past the size are the creator's own to define, so only a filesystem Linux
    /// made is held to them.
    fn meaningless_field(&self, ino: u32, inode: &Inode, raw: &[u8]) -> Option<ReadError> {
        let sized_high = is_regular(inode)
            || is_dir(inode) && self.feature.incompat.bits() & INCOMPAT_LARGEDIR != 0;
        let linux = self.sb.creator_os == 0;
        let deleted = inode.links_count > 0 && !self.orphans_pending();
        let word = |at| u32::from(get_u16(raw, at));
        [
            ("i_dtime", deleted, get_u32(raw, 0x14)),
            ("i_size_high", !sized_high, get_u32(raw, 0x6c)),
            ("i_obso_faddr", true, get_u32(raw, 0x70)),
            (
                "l_i_blocks_high",
                linux && !self.feature.has_huge_file(),
                word(0x74),
            ),
            (
                "l_i_file_acl_high",
                linux && !self.feature.is_64bit(),
                word(0x76),
            ),
        ]
        .into_iter()
        .find(|&(_, meaningless, value)| meaningless && value != 0)
        .map(|(field, _, value)| ReadError::MeaninglessField {
            inode: ino,
            field,
            value,
        })
    }

    /// Report each inode in use that no entry names, and each whose link count is not the
    /// number that do, from `references`, the entries of every directory; and each attribute
    /// block whose count of the inodes sharing it is not the number that do.
    ///
    /// The inodes below the first an ordinary file takes are the format's own and no entry
    /// names them, and so are the ones it puts past that: the orphan file, a quota's, and an
    /// inode holding an attribute's value.
    fn scan_references(
        &mut self,
        in_use: &InodeUse,
        references: &References,
        out: &mut Findings<Anomaly>,
    ) {
        let own = [
            self.sb.journal_inum,
            self.sb.orphan_file_inum,
            get_u32(&self.sb_raw, PROJECT_QUOTA_OFFSET),
        ];
        // The word after the magic counts the inodes, and the one after that the blocks, which
        // is one (documented, the ext4 Extended Attributes page).
        for (&at, &found) in &references.attribute_blocks {
            if out.is_full() {
                return;
            }
            let Ok(block) = self.block(at) else {
                continue;
            };
            let (recorded, blocks) = (get_u32(&block, 4), get_u32(&block, 8));
            if recorded != found {
                out.push(
                    ReadError::AttributeBlockCount {
                        block: at,
                        recorded,
                        found,
                    }
                    .anomaly(),
                );
            }
            if blocks != 1 {
                let mut anomaly = ReadError::Parse(ParseError::InvalidField {
                    structure: "XattrBlock",
                    field: "h_blocks",
                    value: u64::from(blocks),
                })
                .anomaly();
                anomaly.location.block = Some(at);
                out.push(anomaly);
            }
        }
        let pending = self.orphans_pending();
        for g in 0..in_use.groups.len() as u32 {
            for inode in in_use.numbers(g) {
                if out.is_full() {
                    return;
                }
                let ordinary = inode == ROOT_INO || inode >= self.sb.first_ino;
                if !ordinary || own.contains(&inode) {
                    continue;
                }
                let Ok(record) = self.inode(inode) else {
                    continue;
                };
                // One that is no kind of file is reported as that.
                if !names_a_file_type(record.mode) || record.flags.contains(InodeFlags::EA_INODE) {
                    continue;
                }
                let found = references.count(inode);
                let recorded = record.links_count;
                // The field has no room for more subdirectories than this, and says one.
                let past_the_field = is_dir(&record)
                    && recorded == 1
                    && found > u32::from(MAX_LINKS)
                    && self.feature.has_dir_nlink();
                if u32::from(recorded) == found && found > 0 || past_the_field {
                    continue;
                }
                if found > 0 {
                    out.push(
                        ReadError::LinkCount {
                            inode,
                            recorded,
                            found,
                        }
                        .anomaly(),
                    );
                } else if recorded > 0 || !pending {
                    out.push(ReadError::UnreachedInode { inode }.anomaly());
                }
            }
        }
    }

    /// Report where the block bitmaps disagree with the descriptors' counts or mark free what
    /// the filesystem keeps its own structures in, and where two of those structures are placed
    /// over each other. Answers where the structures are.
    ///
    /// A bitmap is read for what it says of its group alone: a block no structure is in and a
    /// file maps may be marked free, and nothing here asks. That takes an account of every
    /// block every file maps, which a scan does not hold.
    fn scan_allocation(
        &mut self,
        groups: u32,
        has_csum: bool,
        out: &mut Findings<Anomaly>,
    ) -> Structures {
        let mut placed = Vec::new();
        for g in 0..groups {
            let Ok(desc) = self.group_descriptor(g) else {
                continue;
            };
            for run in self.group_structures(g, &desc) {
                // A bitmap past the filesystem is reported by the read of it, and a table
                // that only ends past it by nothing else.
                let inside = run.start >= u64::from(self.sb.first_data_block)
                    && run.end <= self.sb.blocks_count;
                if inside {
                    placed.push(run);
                } else if run.start < self.sb.blocks_count {
                    let e = ReadError::OutOfRange {
                        what: "block",
                        index: run.start,
                    };
                    out.push(anomaly_in_bitmap(&e, g, Category::GroupDescriptor));
                }
            }
        }
        let (structures, overlaps) = Structures::of(placed);
        for block in overlaps {
            out.push(ReadError::StructuresOverlap { block }.anomaly());
        }

        let ratio = self.cluster_blocks();
        let (what, per_group) = if ratio == 1 {
            ("free blocks", self.sb.blocks_per_group)
        } else {
            ("free clusters", self.sb.clusters_per_group)
        };
        for g in 0..groups {
            if out.is_full() {
                break;
            }
            let Ok(desc) = self.group_descriptor(g) else {
                continue;
            };
            // A group marked uninitialized has no bitmap yet to say anything. A copy's mark may
            // be out of date, and nothing beside it says whether it is.
            if desc.flags & BG_BLOCK_UNINIT != 0 && self.uninit_flags_apply() {
                continue;
            }
            let bitmap = match self.block(desc.block_bitmap) {
                Ok(bitmap) => bitmap,
                Err(e) => {
                    // The pass over the bitmaps' checksums reads it as well, and says so.
                    if !has_csum {
                        out.push(anomaly_in_bitmap(&e, g, Category::Bitmap));
                    }
                    continue;
                }
            };
            let first = self.group_start(g);
            let last = first
                .saturating_add(u64::from(self.sb.blocks_per_group))
                .min(self.sb.blocks_count);
            let bits = u32::try_from((last - first).div_ceil(ratio))
                .unwrap_or(u32::MAX)
                .min(per_group);
            // A position past the block has no bit to mark it, and is free.
            let held = bitmap.len() as u64 * 8;
            let free = bits - used_in_prefix(&bitmap, u64::from(bits).min(held)) as u32;
            if free != desc.free_blocks_count && !self.is_earlier(g) {
                out.push(
                    ReadError::GroupCount {
                        group: g,
                        what,
                        recorded: desc.free_blocks_count,
                        counted: free,
                    }
                    .anomaly(),
                );
            }
            if first_clear(&bitmap, u64::from(bits)..held).is_some() {
                out.push(
                    ReadError::BitmapPadding {
                        group: g,
                        what: "block",
                    }
                    .anomaly(),
                );
            }
            let unmarked = structures.within(first..last).find_map(|run| {
                let bits = (run.start - first) / ratio..(run.end - first).div_ceil(ratio);
                let clear = first_clear(&bitmap, bits)?;
                Some(run.start.max(first + clear * ratio))
            });
            if let Some(index) = unmarked {
                out.push(
                    ReadError::StructureMarkedFree {
                        what: "block",
                        index,
                    }
                    .anomaly(),
                );
            }
        }
        structures
    }

    /// The runs of blocks group `g` keeps the filesystem's structures in: its copy of the
    /// superblock and the descriptor table where it has one, and the bitmaps and the inode
    /// table its descriptor `desc` places.
    fn group_structures(&self, g: u32, desc: &GroupDescriptor) -> Vec<std::ops::Range<u64>> {
        let start = self.group_start(g);
        let table = (u64::from(self.sb.inodes_per_group) * u64::from(self.sb.inode_size))
            .div_ceil(self.block_size as u64);
        let one = |block: u64| block..block.saturating_add(1);
        let mut runs = vec![
            one(desc.block_bitmap),
            one(desc.inode_bitmap),
            desc.inode_table..desc.inode_table.saturating_add(table),
        ];
        let per_block = (self.block_size / self.desc_size()).max(1) as u64;
        let meta = self.feature.incompat.contains(Incompat::META_BG);
        let copy = carries_superblock(g, &self.sb);
        if copy {
            runs.push(one(start));
        }
        // The table whole after each copy of the superblock, with the blocks set aside for it
        // to grow into; or, past the meta-groups that keep it so, the one block of a
        // meta-group's own descriptors, in its first group, its second and its last.
        let whole = if meta {
            u64::from(self.sb.first_meta_bg)
        } else {
            u64::from(self.group_count()).div_ceil(per_block)
        };
        let meta_group = u64::from(g) / per_block;
        if meta && meta_group >= whole {
            let at = u64::from(g) % per_block;
            if at == 0 || at == 1 || at == per_block - 1 {
                runs.push(one(start + u64::from(copy)));
            }
        } else if copy {
            let reserved = if meta {
                0
            } else {
                u64::from(self.sb.reserved_gdt_blocks)
            };
            runs.push(start + 1..start + 1 + whole + reserved);
        }
        runs
    }

    /// How many blocks one bit of a block bitmap stands for.
    fn cluster_blocks(&self) -> u64 {
        blocks_per_cluster(&self.sb)
    }

    /// Report where group `g`'s inode bitmap, which marks `numbers` in use, disagrees with the
    /// descriptor's counts, marks free an inode the format keeps for itself, or, where it is not
    /// `padded`, leaves a bit past the group's last inode clear.
    fn scan_inodes_in_use(
        &mut self,
        g: u32,
        numbers: &[u32],
        padded: bool,
        out: &mut Findings<Anomaly>,
    ) {
        let Ok(desc) = self.group_descriptor(g) else {
            return;
        };
        let per_group = self.sb.inodes_per_group;
        let counted = per_group.saturating_sub(numbers.len() as u32);
        // A copy's counts are those of when it was written.
        let earlier = self.is_earlier(g);
        if desc.free_inodes_count != counted && !earlier {
            out.push(
                ReadError::GroupCount {
                    group: g,
                    what: "free inodes",
                    recorded: desc.free_inodes_count,
                    counted,
                }
                .anomaly(),
            );
        }
        // The format's own inodes are the first of the filesystem's, so of its first group's,
        // and `numbers` is in order.
        let first = u64::from(g) * u64::from(per_group) + 1;
        let own = (first..first + u64::from(per_group))
            .take_while(|&n| n < u64::from(self.sb.first_ino))
            .zip(
                numbers
                    .iter()
                    .map(|&n| u64::from(n))
                    .chain(std::iter::repeat(0)),
            )
            .find(|(expected, marked)| expected != marked);
        if let Some((index, _)) = own {
            out.push(
                ReadError::StructureMarkedFree {
                    what: "inode",
                    index,
                }
                .anomaly(),
            );
        }
        // How many inodes at the end of the group's table no driver has used, which a checker
        // takes as leave not to read them. The features that mark a group uninitialized are what
        // define the count (documented), and an inode in use among them is one it passes over.
        let applies = self.uninit_flags_apply();
        let past_the_last = numbers.last().map_or(per_group, |&last| {
            (first + u64::from(per_group) - 1 - u64::from(last)) as u32
        });
        if !earlier && desc.itable_unused > if applies { past_the_last } else { 0 } {
            out.push(
                ReadError::GroupCount {
                    group: g,
                    what: "unused inodes",
                    recorded: desc.itable_unused,
                    counted: if applies { past_the_last } else { 0 },
                }
                .anomaly(),
            );
        }
        if desc.flags & BG_INODE_UNINIT != 0 && applies {
            return;
        }
        if !padded {
            out.push(
                ReadError::BitmapPadding {
                    group: g,
                    what: "inode",
                }
                .anomaly(),
            );
        }
    }

    /// Collect the anomalies in one inode's block mapping, whichever kind it carries.
    ///
    /// For an extent tree: external-node checksum mismatches, unreadable or
    /// unparseable nodes, index pointers out of range, a tree deeper than the reader
    /// follows, and leaf runs that fall outside the filesystem. An inode whose mapping
    /// fits inline has no external node to check.
    ///
    /// For a classic block map: that every pointer names a block the filesystem has.
    /// An indirect block carries no checksum — the classic map predates them — so
    /// there is nothing to recompute, but the map is still walked. Skipping it would
    /// let a scan report a clean bill of health for a mapping it never looked at, which
    /// on ext2 and ext3, where *every* inode is mapped this way, means reporting a
    /// clean bill of health for the whole filesystem.
    ///
    /// Every block either names is held to being none of the ones `structures` says the
    /// filesystem keeps for itself, and the first that is one is reported. A map that reads
    /// whole is held to the count the inode keeps of what it holds, which `value_clusters` is a
    /// part of, and the journal's to every block of its length.
    #[allow(clippy::too_many_arguments)]
    fn scan_inode_map(
        &mut self,
        ino: u32,
        inode: &Inode,
        has_csum: bool,
        csum: &Crc32c,
        structures: &Structures,
        value_clusters: Option<u64>,
        visited: &mut HashSet<u64>,
        out: &mut Findings<Anomaly>,
    ) {
        // The resize inode maps the blocks set aside beside each descriptor table, which are
        // the filesystem's own.
        let none = Structures::default();
        let mut mapped = MappedBlocks {
            structures: if ino == RESIZE_INO { &none } else { structures },
            met: None,
            cluster: self.cluster_blocks(),
            data: 0,
            clusters: 0,
            last: None,
            claims: None,
        };
        // The attribute block is the inode's as a block its map names is.
        if inode.file_acl != 0 {
            mapped.hold_own(inode.file_acl);
        }
        let before = out.count();
        self.scan_map_of(ino, inode, has_csum, csum, &mut mapped, visited, out);
        // A map with a fault in it is reported for that, and what it adds up to says nothing.
        let whole = out.count() == before;
        if let Some(block) = mapped.met {
            out.push(anomaly_at_inode(&ReadError::StructureMapped { block }, ino));
        }
        if !whole {
            return;
        }
        // The format's own inodes that nothing uses record no type. The pinned `e2fsck` passes
        // the count in all but one of them, whatever it says (observed).
        if let Some(values) = value_clusters
            && inode.mode & 0o170000 != 0
        {
            let sectors = mapped.cluster * (self.block_size as u64 / 512);
            let found = mapped
                .clusters
                .saturating_add(values)
                .saturating_mul(sectors);
            if inode.blocks != found {
                out.push(
                    ReadError::BlockCount {
                        inode: ino,
                        recorded: inode.blocks,
                        found,
                    }
                    .anomaly(),
                );
            }
        }
        if ino == self.sb.journal_inum
            && self.feature.has_journal()
            && mapped.data < inode.size.div_ceil(self.block_size as u64)
        {
            out.push(
                ReadError::JournalMalformed {
                    log_block: 0,
                    detail: "a journal file that does not map every block of its length",
                }
                .anomaly(),
            );
        }
    }

    /// [`scan_inode_map`](Self::scan_inode_map), holding each block the map names through
    /// `mapped`.
    #[allow(clippy::too_many_arguments)]
    fn scan_map_of(
        &mut self,
        ino: u32,
        inode: &Inode,
        has_csum: bool,
        csum: &Crc32c,
        mapped: &mut MappedBlocks<'_>,
        visited: &mut HashSet<u64>,
        out: &mut Findings<Anomaly>,
    ) {
        if !inode.flags.contains(InodeFlags::EXTENTS) {
            // A fast symlink's target and a device node's major and minor share the
            // i_block area a classic map's pointers would occupy; only an inode that
            // maps data has pointers there to validate. Walking the others would read a
            // target string or a device number as block numbers.
            if !maps_data(inode) {
                return;
            }
            if let Err(e) = self.scan_block_map(inode, mapped, visited) {
                // A classic block map is no subsystem of its own: a pointer that falls
                // outside the filesystem belongs to the inode that holds the map, or the
                // directory the map is for.
                let owner = if is_dir(inode) {
                    Category::Directory
                } else {
                    Category::Inode
                };
                out.push(anomaly_in_mapping(&e, ino, owner));
            }
            return;
        }
        // The inode is extent-mapped. Whether the feature word agrees is reported by
        // `scan_feature_coherence`, which holds every such rule; the tree itself is
        // scanned here whatever that word says.
        //
        // Every node in one inode's tree shares a seed.
        let ctx = ExtentScanCtx {
            ino,
            seed: recipe::inode_seed(csum, ino, inode.generation),
            has_csum,
        };
        let mut own = HashSet::new();
        self.scan_extent_node(
            &ctx,
            &inode.block,
            None,
            &(0..u64::MAX),
            mapped,
            &mut own,
            visited,
            out,
        );
    }

    /// Report every disagreement between one inode's own bytes and the feature words the
    /// superblock advertises.
    ///
    /// A feature word is a promise about what the filesystem's structures look like, so an
    /// inode that carries a structure the word denies makes the image self-contradictory:
    /// a reader cannot tell which of the two to believe, and a kernel that trusts the word
    /// reads the inode wrongly. Each rule here is one `e2fsck` faults (observed), and each has a
    /// counterpart on the writing side, where the formatter refuses to emit the pair —
    /// these are what catch the same incoherence in an image this crate did not write.
    ///
    /// The mapping flag and the attribute-block pointer are structural: they decide how
    /// the reader interprets bytes, so a disagreement leaves it unable to vouch for what
    /// it read. The size and the hash-index flag are conformance deviations, read
    /// correctly either way — for the size and for a directory's flag, what is missing is
    /// the word that should advertise it; for the flag on anything but a directory, the
    /// flag itself describes an organization that file does not have.
    fn scan_feature_coherence(&self, ino: u32, inode: &Inode, out: &mut Findings<Anomaly>) {
        if inode.flags.contains(InodeFlags::EXTENTS) && !self.feature.has_extents() {
            out.push(ReadError::ExtentFlagWithoutFeature { inode: ino }.anomaly());
        }
        for (flag, name, feature) in [
            (InodeFlags::ENCRYPT, "encrypt", INCOMPAT_ENCRYPT),
            (InodeFlags::INLINE_DATA, "inline_data", INCOMPAT_INLINE_DATA),
            (InodeFlags::CASEFOLD, "casefold", INCOMPAT_CASEFOLD),
        ] {
            if inode.flags.contains(flag) && self.feature.incompat.bits() & feature == 0 {
                out.push(
                    ReadError::FlagWithoutFeature {
                        inode: ino,
                        flag: name,
                    }
                    .anomaly(),
                );
            }
        }
        if inode.file_acl != 0 && !self.feature.has_ext_attr() {
            out.push(
                ReadError::XattrBlockWithoutFeature {
                    inode: ino,
                    block: inode.file_acl,
                }
                .anomaly(),
            );
        }
        if is_regular(inode) && inode.size >= LARGE_FILE_MIN_SIZE && !self.feature.has_large_file()
        {
            out.push(
                ReadError::LargeFileWithoutFeature {
                    inode: ino,
                    size: inode.size,
                }
                .anomaly(),
            );
        }
        // The hash-index flag is two rules, not one, and each names a different thing to
        // fix: a directory whose flag the feature words deny, and an inode carrying the
        // flag that is not a directory at all. An inode can be both. Reporting the first
        // for the second would describe a regular file as a hash-indexed directory.
        if inode.flags.contains(InodeFlags::INDEX) {
            if is_dir(inode) {
                if !self.feature.has_dir_index() {
                    out.push(ReadError::IndexFlagWithoutFeature { inode: ino }.anomaly());
                }
            } else {
                out.push(ReadError::IndexFlagOnNonDirectory { inode: ino }.anomaly());
            }
        }
    }

    /// Flag inode `ino` for what its two attribute regions hold that a read of them refuses,
    /// and for a name stored under no namespace index.
    ///
    /// Checked on every image rather than only a checksummed one: the bytes are exactly as
    /// they were written, so no checksum disagrees with them. Reported here:
    ///
    /// - A region that does not read as one: an attribute block the filesystem does not
    ///   have, one that does not open with the attribute magic, and an entry or a value
    ///   that runs outside its region. A read of the inode's attributes fails on each.
    /// - A value a read follows a structure to and refuses: a `system.posix_acl_*`
    ///   attribute holding bytes that are not a stored ACL, a value an attribute keeps in
    ///   an inode that does not hold it, and an inline inode's content that does not hold
    ///   together.
    /// - A name under name index 0, which reads back as stored and which the pinned
    ///   `e2fsck` faults in an attribute block (observed).
    ///
    /// A value kept in an inode is checked without reading it, by
    /// [`value_inode`](Self::value_inode): its flag, its length, and the feature that allows
    /// it. Only an ACL's value is read, since an ACL is what holds a rule about its bytes,
    /// and that read is bounded at [`MAX_XATTR_VALUE`]. So what a scan allocates here is
    /// bounded by the regions themselves and not by a length an entry claims.
    ///
    /// - An extra area the inode has no room for, since its attributes begin where that ends.
    ///
    /// Answers whether the attribute block itself could not be fetched, so the caller's
    /// checksum pass over the same block reports nothing a second time, and what the values kept
    /// in inodes of their own take, which the inode's block count holds.
    fn scan_stored_values(
        &mut self,
        ino: u32,
        inode: &Inode,
        out: &mut Findings<Anomaly>,
    ) -> AttributesScanned {
        let mut block_unread = false;
        let mut value_clusters = None;
        let cluster = self.cluster_blocks() * self.block_size as u64;
        if let Some(fault) = self.extra_size_fault(inode) {
            out.push(anomaly_at_inode(&fault, ino));
        }
        match self.stored_xattrs(inode) {
            Ok(stored) => {
                for entry in &stored {
                    if entry.index == 0 {
                        out.push(anomaly_at_inode(
                            &ReadError::XattrNameWithoutNamespace {
                                name: entry.name.clone(),
                            },
                            ino,
                        ));
                    }
                }
                value_clusters = Some(
                    stored
                        .iter()
                        .map(|entry| match entry.value {
                            XattrValue::InInode { size, .. } => u64::from(size).div_ceil(cluster),
                            XattrValue::Here(_) => 0,
                        })
                        .fold(0, u64::saturating_add),
                );
                if let Err(e) = self.check_stored_values(stored) {
                    out.push(anomaly_in_mapping(&e, ino, Category::Xattr));
                }
            }
            Err(e) => {
                block_unread = matches!(e, ReadError::OutOfRange { .. } | ReadError::Io { .. });
                out.push(anomaly_in_mapping(&e, ino, Category::Xattr));
            }
        }
        // An inline file's content is read as a read of it would be. A directory's content is
        // its entries, which a read takes from the two regions and not by its size, and which
        // [`scan_dirents`](Self::scan_dirents) walks and reports.
        // A link's is its target, which is held to the rules a read of it is, wherever it is
        // kept. A block the link maps and does not have is the map's, and reported there.
        if is_symlink(inode) && !inode.flags.contains(InodeFlags::ENCRYPT) {
            let fault = match self.stored_target(inode) {
                Ok((_, fault)) => fault,
                Err(e @ (ReadError::BadInlineData { .. } | ReadError::FileTooLarge { .. })) => {
                    Some(e)
                }
                Err(_) => None,
            };
            if let Some(e) = fault {
                out.push(anomaly_at_inode(&e, ino));
            }
        } else if is_inline(inode)
            && !is_dir(inode)
            && let Err(e) = self.inline_stored(inode)
        {
            out.push(anomaly_at_inode(&e, ino));
        }
        AttributesScanned {
            block_unread,
            value_clusters,
        }
    }

    /// What [`xattrs`](Self::xattrs) refuses of the values `stored` names, asked without
    /// reading a value other than an ACL's.
    fn check_stored_values(&mut self, stored: Vec<StoredXattr>) -> Result<(), ReadError> {
        for entry in stored {
            if entry.is_the_formats() {
                continue;
            }
            let is_acl = entry.name == Acl::ACCESS_NAME || entry.name == Acl::DEFAULT_NAME;
            let value = match entry.value {
                XattrValue::Here(value) => value,
                XattrValue::InInode { inode, size } if is_acl => {
                    self.value_in_inode(inode, size)?
                }
                XattrValue::InInode { inode, size } => {
                    self.value_inode(inode, size)?;
                    continue;
                }
            };
            if is_acl {
                crate::ondisk::decode_acl(&value).map_err(|source| ReadError::MalformedAcl {
                    name: entry.name.clone(),
                    source,
                })?;
            }
        }
        Ok(())
    }

    /// Flag directory `ino` for the faults its entry records carry: a name a real ext4
    /// filesystem could not hold, a reference to an inode that is not a file's, a type that is
    /// not the inode's, dot entries other than the two the format opens a directory with, a name held twice, a
    /// directory named twice, and a record that does not frame — or a block that cannot be
    /// read at all, which is the same failure one step earlier. `map` is the directory's
    /// blocks.
    ///
    /// Each is checked on every image rather than only a checksummed one — the records are
    /// exactly as they were written, so no checksum disagrees with them, and an image crafted
    /// to carry one recomputes its checksums over it. A block that cannot be read is the exception: where the image carries checksums,
    /// the checksum pass reads every directory block and names it there, so `has_csum` is
    /// what keeps it from being named twice.
    ///
    /// A hostile name carries a path separator or a NUL (see [`is_hostile_entry`]) and is
    /// impossible on a kernel-checked filesystem. A reference past `s_inodes_count` names
    /// an inode that cannot exist, which is what `e2fsck` reports as an entry with an
    /// invalid inode number (observed). [`read_dir`](Self::read_dir) refuses both, and
    /// reporting them here is what finds them across the whole image without resolving
    /// anything — a directory nothing ever lists is one no read would reach.
    ///
    /// The blocks are walked here rather than through [`read_dir`](Self::read_dir), which
    /// is strict: it abandons a whole directory at its first bad record, and a directory
    /// carrying either fault is exactly the one likely to carry a malformed record too —
    /// so reading through it would skip the check on the directories that most need it. A
    /// record this cannot parse is reported where [`read_dir`](Self::read_dir) would refuse
    /// it, and ends that *block*; the walk goes on to the next.
    ///
    /// Each physical block is read once, and each kind of fault is reported once for the
    /// whole directory, so a crafted map cannot make one inode's finding into thousands.
    /// The walk carries on past a fault it has reported, since the records after it may
    /// hold another kind, and stops once every kind has been found.
    #[allow(clippy::too_many_arguments)]
    fn scan_dirents(
        &mut self,
        ino: u32,
        inode: &Inode,
        map: &DirectoryMap,
        has_csum: bool,
        scanned: ScannedInodes<'_>,
        parentage: &mut Parentage,
        out: &mut Findings<Anomaly>,
    ) {
        // The blocks mapped past the size are the directory's as well: the size is what is
        // wrong about one that has any, and a lenient read lists them.
        let blocks: Vec<u64> = map.blocks.iter().chain(&map.past).copied().collect();
        // An inline directory's entries are its two regions, held to the rules a block's are.
        let inline = if is_inline(inode) {
            let (regions, fault) = inline_dir_regions(inode);
            if let Some(fault) = fault {
                parentage.references.whole = false;
                out.push(anomaly_at_inode(&fault, ino));
            }
            Some(regions)
        } else {
            None
        };
        // An inline directory stores neither of its own two entries, and is linked as one that
        // does.
        if inline.is_some() {
            for named in [ino, inline_parent(inode)] {
                if self.check_dir_entry_inode(named).is_ok() {
                    parentage.references.add(named, scanned.in_use);
                }
            }
        }
        let count = inline
            .as_ref()
            .map_or(blocks.len(), |regions| regions.len());
        let mut read = HashSet::new();
        let names = Names::of(inode);
        let (mut bad_name, mut bad_reference, mut bad_framing) = (false, false, false);
        // The directory that names this one is known once every directory is read, so what its
        // `..` names is held to that there and not here.
        let whose = Whose {
            own: Some(ino),
            parent: (ino == ROOT_INO).then_some(ROOT_INO),
        };
        let (mut bad_dot, mut bad_type) = (false, false);
        let mut up = inline.as_ref().map(|_| inline_parent(inode));
        if inline.is_some()
            && let Some(fault) = inline_parent_fault(inode, whose)
        {
            out.push(anomaly_at_inode(&fault, ino));
            bad_dot = true;
        }
        // The names the directory holds, to find one held twice, and whether one was found:
        // past the first, none is kept.
        let mut held: HashSet<Vec<u8>> = HashSet::new();
        let (mut repeated_name, mut repeated_dir) = (false, false);
        for k in 0..count {
            let read_block = match &inline {
                Some(regions) => Ok(regions[k].clone()),
                None => {
                    let phys = blocks[k];
                    if phys == 0 || !read.insert(phys) {
                        continue;
                    }
                    self.block(phys)
                }
            };
            // A block that does not read is where a strict listing refuses the directory. Where the
            // image carries checksums, the checksum pass reads every directory block and has
            // named this one already; where it does not, nothing else reads it.
            let block = match read_block {
                Ok(block) => block,
                Err(e) => {
                    parentage.references.whole = false;
                    if !bad_framing && !has_csum {
                        out.push(anomaly_in_mapping(&e, ino, Category::Directory));
                        bad_framing = true;
                    }
                    continue;
                }
            };
            // Each record through the parser a read uses, its faults named rather than
            // refused: a record that does not frame is where a strict listing refuses the
            // directory, so the scan names it there, with or without checksums, since a
            // checksum says the bytes are the ones written, not that they describe records.
            // Each kind of fault is named once per directory.
            let mut counted = true;
            let mut on_fault = |kind: RecordFault, e: ReadError| {
                counted &= !matches!(kind, RecordFault::Framing | RecordFault::Name);
                let named = match kind {
                    RecordFault::Framing => &mut bad_framing,
                    RecordFault::Name => &mut bad_name,
                    RecordFault::Reference => &mut bad_reference,
                    RecordFault::Type => &mut bad_type,
                    RecordFault::Dot => &mut bad_dot,
                };
                if !*named {
                    out.push(anomaly_at_inode(&e, ino));
                    *named = true;
                }
                Ok(())
            };
            let mut met = Vec::new();
            let mut named = Vec::new();
            let mut references = Vec::new();
            let place = match inline {
                Some(_) => Place::Later,
                None => Place::of_block(k as u64, whose),
            };
            let _ = self.for_each_entry_in_block(
                &block,
                place,
                names,
                Some(scanned),
                &mut on_fault,
                &mut |entry: Entry| {
                    references.push(entry.inode);
                    // The two entries a directory holds for itself and its parent name
                    // directories the tree reaches by their own names.
                    if entry.name == b".." && matches!(place, Place::First(_)) {
                        up.get_or_insert(entry.inode);
                    } else if !crate::path::is_dot_entry(&entry.name) {
                        named.push((entry.inode, entry.file_type));
                        if !repeated_name && !held.insert(entry.name) {
                            repeated_name = true;
                            met.push(ReadError::RepeatedName { inode: entry.inode });
                        }
                    }
                    Ok(std::ops::ControlFlow::Continue(()))
                },
            );
            if repeated_name {
                held = HashSet::new();
            }
            parentage.references.whole &= counted;
            for inode in references {
                parentage.references.add(inode, scanned.in_use);
            }
            // The inode an entry names says whether the entry is a directory's name, as it does
            // to a walk. An inode that does not read, or that is no kind of file, is the inode
            // loop's to report.
            for (number, recorded) in named {
                let Some(file_type) = self.file_type_of(number, &mut parentage.types) else {
                    continue;
                };
                if !bad_type
                    && names_a_file_type(file_type)
                    && let Some(fault) = self.entry_type_fault(number, recorded, file_type)
                {
                    bad_type = true;
                    met.push(fault);
                }
                if file_type != 0o040000 {
                    continue;
                }
                if !parentage.named.insert(number) {
                    if !repeated_dir {
                        repeated_dir = true;
                        met.push(ReadError::RepeatedDirectory { inode: number });
                    }
                } else if let Some(fault) = parentage.tie(number, Half::NamedBy(ino)) {
                    out.push(anomaly_at_inode(&fault, number));
                }
            }
            for e in &met {
                out.push(anomaly_at_inode(e, ino));
            }
            let found = [
                bad_name,
                bad_reference,
                bad_framing,
                bad_type,
                bad_dot,
                repeated_name,
                repeated_dir,
            ];
            if found.into_iter().all(|found| found) {
                break;
            }
        }
        if ino != ROOT_INO
            && let Some(up) = up
            && let Some(fault) = parentage.tie(ino, Half::Up(up))
        {
            out.push(anomaly_at_inode(&fault, ino));
        }
    }

    /// Report the faults of the extent node `node` of inode `ctx.ino`'s tree, and of every node
    /// below it. `level` is the depth the node above puts it at, and [`None`] for the root.
    ///
    /// Each node is held to the logical `range` its parent's entry gives it, as a read holds
    /// it (see [`walk_extent_node`](Self::walk_extent_node)). `own` is the nodes of this
    /// inode's tree, and a node reached twice within it is a cyclic or fanned-out tree, which
    /// a read refuses; `visited` is every node of the scan, and a node another inode's tree
    /// reached first is not read again, which is what bounds the scan's work.
    #[allow(clippy::too_many_arguments)]
    fn scan_extent_node(
        &mut self,
        ctx: &ExtentScanCtx,
        node: &[u8],
        level: Option<u16>,
        range: &std::ops::Range<u64>,
        mapped: &mut MappedBlocks<'_>,
        own: &mut HashSet<u64>,
        visited: &mut HashSet<u64>,
        out: &mut Findings<Anomaly>,
    ) {
        let parsed = match parse_node(node) {
            Ok(n) => n,
            Err(e) => {
                out.push(anomaly_at_inode(&ReadError::Parse(e), ctx.ino));
                return;
            }
        };
        if !parsed.is_at(level) || !parsed.holds_range(range) {
            out.push(anomaly_at_inode(&ReadError::BadExtentTree, ctx.ino));
            return;
        }
        // A node says how many entries it has room for, and what writes to it trusts that. The
        // pinned `e2fsck` takes the room the node has and as little as two entries fewer in an
        // inode, or one in a block (observed).
        let room = get_u16(node, 4);
        let least = node_capacity(node.len()) - if level.is_none() { 2 } else { 1 };
        if usize::from(room) < least {
            let fault = ReadError::Parse(ParseError::InvalidField {
                structure: "ExtentHeader",
                field: "eh_max",
                value: u64::from(room),
            });
            out.push(anomaly_at_inode(&fault, ctx.ino));
        }
        let below = parsed.below();
        match parsed {
            ExtentNode::Leaves(leaves) => {
                let first_data_block = u64::from(self.sb.first_data_block);
                for leaf in leaves {
                    let end = leaf.start.saturating_add(u64::from(leaf.len));
                    mapped.hold_data(leaf.start, u64::from(leaf.len));
                    if leaf.start < first_data_block || end > self.sb.blocks_count {
                        out.push(anomaly_in_mapping(
                            &ReadError::OutOfRange {
                                what: "block",
                                index: leaf.start,
                            },
                            ctx.ino,
                            Category::ExtentTree,
                        ));
                    }
                }
            }
            ExtentNode::Index { entries, .. } => {
                for (at, idx) in entries.iter().enumerate() {
                    // A node this tree reaches twice is a cycle or a fan-out, which a read
                    // refuses, so it is reported once and the tree is not followed further.
                    mapped.hold_own(idx.leaf);
                    if !own.insert(idx.leaf) {
                        out.push(anomaly_at_inode(&ReadError::BadExtentTree, ctx.ino));
                        return;
                    }
                    // Read each external node once across the scan: a node another tree
                    // reached first is not read again, so crafted trees sharing their nodes
                    // cannot fan the walk out unbounded. It is named, since what that other
                    // tree's walk found in it says nothing of this one.
                    if !visited.insert(idx.leaf) {
                        out.push(anomaly_at_inode(
                            &ReadError::MappingBlockShared { block: idx.leaf },
                            ctx.ino,
                        ));
                        continue;
                    }
                    let lo = u64::from(idx.block);
                    let hi = entries
                        .get(at + 1)
                        .map_or(range.end, |next| u64::from(next.block));
                    let child = match self.block(idx.leaf) {
                        Ok(c) => c,
                        Err(e) => {
                            out.push(anomaly_in_mapping(&e, ctx.ino, Category::ExtentTree));
                            continue;
                        }
                    };
                    if ctx.has_csum
                        && let Some(fault) = self.extent_node_fault(ctx.seed, idx.leaf, &child)
                    {
                        out.push(anomaly_at_inode(&fault, ctx.ino));
                    }
                    self.scan_extent_node(ctx, &child, below, &(lo..hi), mapped, own, visited, out);
                }
            }
        }
    }

    /// Read inode `number`.
    ///
    /// Where the image carries checksums, the inode is held to its own as it is loaded, and so
    /// is each block it maps as a read of that block loads it. A lenient read keeps a checksum
    /// that does not hold in [`passed_deviations`](crate::FsTree::passed_deviations) and hands
    /// out the inode as its bytes stand.
    ///
    /// # Errors
    ///
    /// [`ReadError::NoSuchInode`] if the number is zero or past the inode count;
    /// [`ReadError::ChecksumMismatch`] under a strict policy where the inode's checksum does not
    /// hold; [`ReadError`] variants if its bytes cannot be located or parsed.
    pub fn inode(&mut self, number: u32) -> Result<Inode, ReadError> {
        self.inode_reached(number, None)
    }

    /// [`inode`](Self::inode), for the inode the entry at `path` leads to, where the read knows
    /// one.
    fn inode_reached(&mut self, number: u32, path: Option<&[u8]>) -> Result<Inode, ReadError> {
        let raw = self.inode_raw(number)?;
        if !self.listed.is_empty() {
            let record = self.parse_inode(number, &raw);
            let names = record.is_ok_and(|inode| is_dir(&inode));
            self.hold_inode_record(number, names, path)?;
        }
        if !self.whole_pass
            && self.feature.has_metadata_csum()
            && self.held_in_use(number, &raw)
            && let Some(fault) = self.inode_checksum_fault(number, &raw)
        {
            self.pass(fault)?;
        }
        self.parse_inode(number, &raw)
    }

    /// Whether inode `number` is one the filesystem holds to its checksum: one its group's
    /// bitmap marks in use. Observed: the pinned `e2fsck` passes an inode its bitmap marks free
    /// whatever its checksum, its mode, its size and its link count hold, and `mke2fs` leaves a
    /// slot no file was given all zeros, checksum included. A group whose inodes are marked
    /// uninitialized holds none in use, and an allocation that does not read or hold to its
    /// checksums leaves the inode held.
    ///
    /// Where the group's descriptor is a copy's, no checksum vouches for the bitmap, so every
    /// inode whose slot, `raw`, holds anything is held to its own.
    fn held_in_use(&mut self, number: u32, raw: &[u8]) -> bool {
        let group = number.saturating_sub(1) / self.sb.inodes_per_group.max(1);
        if self.is_earlier(group) {
            return raw.iter().any(|&byte| byte != 0);
        }
        self.allocation(number)
            .map_or(true, |held| held == InodeAllocation::InUse)
    }

    /// Whether inode `number` is in use, by its group's descriptor and inode bitmap.
    ///
    /// [`inode`](Self::inode) reads the record of any number the filesystem has an inode at. A
    /// record that is not in use is what was left there: a deleted file's names the blocks the
    /// file had, which another file may hold since.
    ///
    /// Where the filesystem carries checksums, the descriptor and the bitmap are held to theirs.
    /// A lenient read keeps a fault of either in
    /// [`passed_deviations`](crate::FsTree::passed_deviations) and answers
    /// [`InodeAllocation::Unknown`].
    ///
    /// Of a filesystem opened by a copy of its superblock ([`OpenOptions::superblock`]), a
    /// group whose descriptor is the copy's is answered by its bitmap as it reads and by the
    /// inode's own record, since the flags and the bitmap's checksum are those of when the copy
    /// was written.
    ///
    /// # Errors
    ///
    /// [`ReadError::NoSuchInode`] if the number is zero or past the inode count; under a strict
    /// policy, [`ReadError::ChecksumMismatch`] where a checksum does not hold, and the variant
    /// that says so where the group's descriptor or its bitmap does not read;
    /// [`ReadError::Io`] if the source fails.
    pub fn inode_allocation(&mut self, number: u32) -> Result<InodeAllocation, ReadError> {
        match self.allocation(number) {
            Err(e) if !matches!(e, ReadError::NoSuchInode { .. }) && !e.is_source() => {
                self.pass(e)?;
                Ok(InodeAllocation::Unknown)
            }
            Ok(answer @ (InodeAllocation::InUse | InodeAllocation::Free)) => {
                let per_group = self.sb.inodes_per_group.max(1);
                let index = (number - 1) % per_group;
                self.hold_inode_bitmap((number - 1) / per_group, index..index + 1)?;
                Ok(answer)
            }
            answered => answered,
        }
    }

    /// Hold the descriptor and the inode bitmap of group `group` to the checksums the
    /// filesystem gives them. The verdict on the last group asked about is held, since inodes
    /// are read mostly a group at a time.
    fn allocation_holds(&mut self, group: u32) -> Result<(), ReadError> {
        if let Some((held, fault)) = &self.allocation_fault
            && *held == group
        {
            return fault.as_deref().cloned().map_or(Ok(()), Err);
        }
        let raw = self.group_descriptor_raw(group)?;
        let desc = GroupDescriptor::read_from(&raw, self.desc_size())?;
        let mut fault = self.descriptor_fault(group, &raw, &desc);
        if fault.is_none() && self.feature.has_metadata_csum() {
            fault = match self.inode_bitmap_holds(group, &desc, &self.checksummer()) {
                Ok(()) => None,
                Err(e) if e.is_source() => return Err(e),
                Err(e) => Some(e),
            };
        }
        self.allocation_fault = Some((group, fault.clone().map(Box::new)));
        fault.map_or(Ok(()), Err)
    }

    /// [`inode_allocation`](Self::inode_allocation), with every fault an error.
    fn allocation(&mut self, number: u32) -> Result<InodeAllocation, ReadError> {
        if number == 0 || number > self.sb.inodes_count {
            return Err(ReadError::NoSuchInode { inode: number });
        }
        let per_group = self.sb.inodes_per_group.max(1);
        let index = (number - 1) % per_group;
        let group = (number - 1) / per_group;
        self.allocation_holds(group)?;
        let desc = self.group_descriptor(group)?;
        let applies = self.uninit_flags_apply();
        let empty = applies && desc.flags & BG_INODE_UNINIT != 0;
        let earlier = self.is_earlier(group);
        if !empty || earlier {
            self.check_block(desc.inode_bitmap)?;
            let at = offset_of(
                u64::from(index / 8),
                desc.inode_bitmap,
                self.block_size as u64,
            )
            .ok_or(ReadError::OutOfRange {
                what: "block",
                index: desc.inode_bitmap,
            })?;
            if self.table_bytes(at, 1)?[0] & (1 << (index % 8)) != 0 {
                // Where the copy says no driver had used the group, the bit is either a
                // driver's since or what the device held before the format, and the record says
                // which. A record that is there and does not hold leaves it unsaid.
                if empty && earlier && !self.holds_a_record(number)? {
                    let raw = self.inode_raw(number)?;
                    return match self.inode_checksum_fault(number, &raw) {
                        Some(fault) if raw.iter().any(|&byte| byte != 0) => Err(fault),
                        _ => Ok(InodeAllocation::Uninitialized),
                    };
                }
                return Ok(InodeAllocation::InUse);
            }
        }
        if earlier && applies {
            // The copy's count of the slots never given out is as old as its flags, so the slot
            // is what says whether anything was written there.
            return Ok(if self.holds_a_record(number)? {
                InodeAllocation::Free
            } else {
                InodeAllocation::Uninitialized
            });
        }
        // The descriptor counts the inodes at the end of its table that were never given out,
        // and a flag beside the count says the table was zeroed. Without the flag nothing says
        // what a slot past the last inode given out holds.
        let given = per_group.saturating_sub(desc.itable_unused);
        let unwritten = applies && desc.flags & BG_INODE_ZEROED == 0 && (empty || index >= given);
        Ok(if unwritten {
            InodeAllocation::Uninitialized
        } else {
            InodeAllocation::Free
        })
    }

    /// Inode `number` out of its bytes on disk, `raw`, as every read of one takes it.
    fn parse_inode(&self, number: u32, raw: &[u8]) -> Result<Inode, ReadError> {
        let mut inode = Inode::read_from(raw, self.sb.inode_size)?;
        self.mask_ungated_halves(&mut inode, raw);
        inode.number = number;
        Ok(inode)
    }

    /// Drop the high half of the two inode fields whose upper bytes are another field
    /// entirely when the feature that defines them is clear, and fold the block count's
    /// per-inode unit into the one every consumer here counts in.
    ///
    /// The byte layer joins both halves unconditionally, because whether the upper bytes are
    /// a high half at all is a question about the *feature words*, which the byte layer does
    /// not have. Here it does, so this is where the gate belongs. The ext4 documentation's
    /// inode table gives the block count's high half at 0x74 under `huge_file`, and the
    /// attribute block's at 0x76 under `64bit`, whose fields exist only when it is set (the
    /// group descriptor and superblock pages). The pinned `e2fsck` calls either word one that
    /// should be zero without its feature (observed).
    ///
    /// Without those features the bytes are other fields, and a filesystem another system
    /// wrote may leave them non-zero. Read as high halves they would charge an inode for
    /// blocks it does not own, and read its attributes from a block it does not name.
    ///
    /// One high half runs the other way. The byte layer takes a size's high word at 0x6c for
    /// a regular file alone, since for anything else it was ext2's `i_dir_acl`. Under
    /// `large_dir`, the feature for a directory past 2 GiB, it is a directory's high word as
    /// well, documented as the upper half of a file's or a directory's size, so it is joined
    /// from `raw` there.
    fn mask_ungated_halves(&self, inode: &mut Inode, raw: &[u8]) {
        if self.feature.incompat.bits() & INCOMPAT_LARGEDIR != 0 && is_dir(inode) {
            inode.size |= u64::from(get_u32(raw, 0x6c)) << 32;
        }
        if !self.feature.has_huge_file() {
            inode.blocks &= u64::from(u32::MAX);
        } else if inode.flags.contains(InodeFlags::HUGE_FILE) {
            // Under the feature, the per-inode flag moves the field's unit from 512-byte
            // sectors to filesystem blocks (the documentation's `i_blocks_lo` row). Every
            // consumer here counts sectors, so the unit is folded away where the halves are.
            inode.blocks = inode.blocks.saturating_mul(self.block_size as u64 / 512);
        }
        if !self.feature.is_64bit() {
            inode.file_acl &= u64::from(u32::MAX);
        }
    }

    /// Where the record of inode `number` begins, counted from the filesystem's first byte. The
    /// whole of it is inside the filesystem.
    fn inode_place(&mut self, number: u32) -> Result<u64, ReadError> {
        if number == 0 || number > self.sb.inodes_count {
            return Err(ReadError::NoSuchInode { inode: number });
        }
        let ipg = self.sb.inodes_per_group;
        if ipg == 0 {
            // A malformed superblock with no inodes per group has nowhere to place
            // this inode; report it missing rather than dividing by zero.
            return Err(ReadError::NoSuchInode { inode: number });
        }
        let group = (number - 1) / ipg;
        let index = u64::from((number - 1) % ipg);
        let desc = self.group_descriptor(group)?;
        let isize = self.sb.inode_size as usize;
        // The inode table block comes from the group descriptor, so a malformed one
        // can push the byte offset past the 64-bit range: treat that as out of range
        // rather than overflowing. `index * isize` is bounded by the group geometry.
        let off = offset_of(
            index * isize as u64,
            desc.inode_table,
            self.block_size as u64,
        )
        .ok_or(ReadError::OutOfRange {
            what: "inode",
            index: u64::from(number),
        })?;
        // The table is placed by a group descriptor, so these bytes are a reference like
        // any other and must lie inside the filesystem. What is bounded is the inode's
        // whole byte range, through the block its last byte falls in rather than the block
        // the table begins in: a table starting inside the filesystem and running past its
        // final block holds inodes on both sides of the boundary, and only the ones wholly
        // inside it are this filesystem's. `read_at` bounds the same bytes by the source,
        // which on an image embedded in a larger one is a different bound and not this one.
        let last_block = off.saturating_add(isize as u64 - 1) / self.block_size as u64;
        if last_block >= self.sb.blocks_count {
            return Err(ReadError::OutOfRange {
                what: "inode",
                index: u64::from(number),
            });
        }
        Ok(off)
    }

    /// Read inode `number` exactly as it sits on disk, at this filesystem's
    /// `s_inode_size`.
    ///
    /// Its checksum covers these bytes. An inode carries fields this crate does not
    /// model — `l_i_version`, which the kernel bumps on every update, and `i_projid` —
    /// so recomputing the checksum from a re-serialized [`Inode`] would zero them and
    /// reject every inode of any filesystem that has been mounted.
    fn inode_raw(&mut self, number: u32) -> Result<Vec<u8>, ReadError> {
        let off = self.inode_place(number)?;
        match self.table_bytes(off, usize::from(self.sb.inode_size)) {
            Err(ReadError::OutOfRange { .. }) => Err(ReadError::OutOfRange {
                what: "inode",
                index: u64::from(number),
            }),
            other => other,
        }
    }

    /// The type bits of inode `number`'s mode as `types` has them, or as its table block does,
    /// zero where they name no type of file, and `None` where the inode does not read.
    ///
    /// The block is taken whole into `types`, for the inodes beside this one. A block that is not
    /// wholly there answers for this one alone, as [`inode_raw`](Self::inode_raw) reads it, so
    /// what is known of an inode is what a read of it finds.
    fn file_type_of(&mut self, number: u32, types: &mut FileTypes) -> Option<u16> {
        if let Some(known) = types.get(number) {
            return Some(known);
        }
        let place = self.inode_place(number).ok()?;
        let size = usize::from(self.sb.inode_size);
        let within = place % self.block_size as u64;
        let slot = within / size as u64;
        if let Ok(block) = self.table_bytes(place - within, self.block_size) {
            // The first inode of a table is its block's first, so the inodes before this one in
            // the block are the ones before it in number, and the ones after it follow to the
            // end of the group.
            let per_group = u64::from(self.sb.inodes_per_group);
            let first = u64::from(number) - slot;
            let left = per_group - (first - 1) % per_group;
            let numbers = first..=(first + left - 1).min(u64::from(self.sb.inodes_count));
            for (number, inode) in numbers.zip(block.chunks_exact(size)) {
                types.set(number as u32, get_u16(inode, 0));
            }
        } else {
            let raw = self.inode_raw(number).ok()?;
            types.set(number, get_u16(&raw, 0));
        }
        types.get(number)
    }

    /// Resolve an inode's extent tree to its leaves, following index nodes to any
    /// depth.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadExtentTree`] if the tree is deeper than the format has;
    /// [`ReadError`] variants if a node cannot be read.
    #[cfg(test)]
    fn extent_leaves(
        &mut self,
        inode: &Inode,
    ) -> Result<Vec<crate::ondisk::ExtentLeaf>, ReadError> {
        self.extent_leaves_in(inode, 0..u64::MAX, &mut Vec::new())
    }

    /// The leaves whose logical runs meet `window`, following only the index entries whose
    /// subtrees could hold one.
    ///
    /// An index entry names the first logical block its subtree covers and the entries of a
    /// node are sorted, so the next entry's first block is where this one's coverage ends —
    /// which is enough to skip a whole subtree without reading a block of it. That is what
    /// makes reading part of a file cost part of a tree: without it every window rebuilds
    /// the entire tree, so a read through an 8 KiB buffer walks it once per two blocks, and
    /// a fragmented file streamed to an archive costs a tree walk per window for as many
    /// windows as it has.
    ///
    /// `doubts` is given what each node in listed bytes maps, whether or not the tree reads.
    ///
    /// # Errors
    ///
    /// [`ReadError::BadExtentTree`] if the tree is deeper than the format has;
    /// [`ReadError`] variants if a node cannot be read.
    fn extent_leaves_in(
        &mut self,
        inode: &Inode,
        window: std::ops::Range<u64>,
        doubts: &mut Vec<Doubt>,
    ) -> Result<Vec<crate::ondisk::ExtentLeaf>, ReadError> {
        let mut leaves = Vec::new();
        let mut walk = TreeWalk::new(inode, self.seal_of(inode), None, u64::MAX);
        let read = self.walk_extent_node(
            &inode.block,
            None,
            &(0..u64::MAX),
            &window,
            &mut walk,
            &mut leaves,
        );
        doubts.append(&mut walk.doubts);
        read?;
        // Leaves come out in logical order because entries within a node are sorted
        // and index nodes are visited in order.
        Ok(leaves)
    }

    /// Collect the leaves of the node `node` meeting `window`, the node holding the logical
    /// blocks `range` its parent's entry gives it, and the depth `level` the node above puts it
    /// at, which is [`None`] for the root.
    ///
    /// Every node descended into is held to its range by
    /// [`ExtentNode::holds_range`], and a node outside it is [`ReadError::BadExtentTree`].
    /// A windowed read descends only the subtrees whose ranges meet its window, so a leaf
    /// placed outside its subtree's range would be found by a read of the whole file and
    /// missed by a read of the part it claims. Holding each node to its range is what keeps
    /// the two from answering differently.
    ///
    /// What `walk` carries says what else each node is held to, and when the walk has what it
    /// is after.
    fn walk_extent_node(
        &mut self,
        node: &[u8],
        level: Option<u16>,
        range: &std::ops::Range<u64>,
        window: &std::ops::Range<u64>,
        walk: &mut TreeWalk,
        out: &mut Vec<crate::ondisk::ExtentLeaf>,
    ) -> Result<(), ReadError> {
        let mut parsed = parse_node(node)?;
        if !parsed.is_at(level) {
            return Err(ReadError::BadExtentTree);
        }
        // A node whose entries are out of place is refused where the policy is fatal at it. A
        // read that goes on past it maps what the entries in order map, so one entry out of
        // place leaves its own blocks unmapped and no others. A pass over the whole image
        // names it and follows no further.
        if !parsed.holds_range(range) {
            if self.whole_pass {
                return Err(ReadError::BadExtentTree);
            }
            self.pass_at(ReadError::BadExtentTree, walk.inode)?;
            parsed = parsed.in_order(range);
        }
        let below = parsed.below();
        match parsed {
            ExtentNode::Leaves(leaves) => {
                // Validate each leaf against the block count before it reaches a reader
                // that would allocate for and read every block it names, the same bound
                // `scan_extent_node` applies. A leaf past the filesystem is a reference
                // out of range, not silently followed, and so is one to the block ahead of the
                // first a file may have.
                let first_data_block = u64::from(self.sb.first_data_block);
                for leaf in &leaves {
                    let end = leaf.start.saturating_add(u64::from(leaf.len));
                    if leaf.start < first_data_block || end > self.sb.blocks_count {
                        return Err(ReadError::OutOfRange {
                            what: "block",
                            index: leaf.start,
                        });
                    }
                }
                // Every leaf in the node is validated, whatever the window: a reference
                // out of range is refused wherever it sits, so which part of a file a
                // caller read cannot decide whether its map is judged. Only the leaves the
                // window meets are collected.
                for leaf in leaves {
                    let lo = u64::from(leaf.block);
                    let hi = lo.saturating_add(u64::from(leaf.len));
                    if hi > window.start && lo < window.end {
                        if leaf.initialized {
                            let held = hi.min(window.end) - lo.max(window.start);
                            walk.found = walk.found.saturating_add(held);
                        }
                        out.push(leaf);
                    }
                }
            }
            ExtentNode::Index { entries, .. } => {
                for (at, idx) in entries.iter().enumerate() {
                    if walk.found >= walk.wanted {
                        break;
                    }
                    // Where this subtree's coverage ends: the next entry's first logical
                    // block, since the entries of a node are sorted and cover the logical
                    // range between them. The last entry runs to the end of the file, which
                    // nothing here bounds, so it is open.
                    let lo = u64::from(idx.block);
                    let hi = entries
                        .get(at + 1)
                        .map_or(range.end, |next| u64::from(next.block));
                    // Every subtree is checked against `visited` whether or not it is
                    // descended into: a repeated pointer is a cyclic tree, and a window that
                    // skipped one would make the refusal depend on which part was read.
                    if !walk.visited.insert(idx.leaf) {
                        return Err(ReadError::BadExtentTree);
                    }
                    if hi <= window.start || lo >= window.end {
                        continue;
                    }
                    if let Some(owner) = walk.tail_of {
                        self.claim_tail_node(idx.leaf, owner)?;
                    }
                    let child = self.block(idx.leaf)?;
                    for met in self.listed_in_block(idx.leaf, 0, node_length(&child)) {
                        walk.doubts.push(Doubt {
                            blocks: lo..hi,
                            range: met.range,
                        });
                    }
                    if let Some(seal) = walk.seal
                        && let Some(fault) = self.extent_node_fault(seal.seed, idx.leaf, &child)
                    {
                        self.pass_at(fault, seal.number)?;
                    }
                    self.walk_extent_node(&child, below, &(lo..hi), window, walk, out)?;
                }
            }
        }
        Ok(())
    }

    /// Reject a reference naming a block the filesystem does not have.
    ///
    /// This is the filesystem's own boundary, and it is a different bound from the
    /// source's length: an image that occupies a partition or a region of a larger file
    /// has bytes past its final block that a reference can still reach, and following one
    /// would read whatever lies beyond the filesystem as its own metadata. The two are
    /// kept together — this bound rejects the reference, and the source's length still
    /// catches an image truncated short of the blocks it claims.
    ///
    /// [`block`](Self::block) applies it to every block it reads. It is called directly
    /// where a pointer is validated without being read: a forensic walk records that a
    /// mapping names a block outside the filesystem rather than fetching what it names.
    fn check_block(&self, block: u64) -> Result<(), ReadError> {
        if block >= self.sb.blocks_count {
            return Err(ReadError::OutOfRange {
                what: "block",
                index: block,
            });
        }
        Ok(())
    }

    /// Refuse to hand back what an encrypted inode holds: a file's data, a directory's names,
    /// or a link's target, whichever `inode` is. Every read of those passes through here first,
    /// so none of them can return ciphertext as though it were the content.
    ///
    /// An inode holds ciphertext where it carries the encrypt flag on a filesystem whose
    /// `encrypt` feature gives the flag its meaning. Without the feature the flag means nothing
    /// and the bytes are what they are: a walk and a lookup keep the flag as the deviation it
    /// is ([`hold_entry`](Self::hold_entry)) and read on.
    fn refuse_ciphertext(&self, inode: &Inode) -> Result<(), ReadError> {
        if !inode.flags.contains(InodeFlags::ENCRYPT)
            || self.feature.incompat.bits() & INCOMPAT_ENCRYPT == 0
        {
            return Ok(());
        }
        let node = if is_dir(inode) {
            "directory"
        } else if is_symlink(inode) {
            "symbolic link"
        } else {
            "file"
        };
        Err(ReadError::Encrypted { node })
    }

    /// Hold inode `number`, which is `inode`, to what the entry leading to it says of it, where
    /// the entry records `recorded`: that it is some kind of file, and the kind the entry
    /// records. A walk and a lookup each ask it of every entry they follow, so the two give one
    /// account of one entry. `path`, where the read knows it, names the entry in what a
    /// lenient read keeps.
    fn hold_entry(
        &mut self,
        number: u32,
        recorded: FileType,
        inode: &Inode,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        self.hold_flags(number, inode, path)?;
        let fault = if !names_a_file_type(inode.mode) {
            ReadError::BadInodeType {
                inode: number,
                file_type: inode.mode & 0o170000,
            }
        } else if let Some(fault) = self.entry_type_fault(number, recorded, inode.mode) {
            fault
        } else {
            return Ok(());
        };
        self.pass_named(fault, number, path)
    }

    /// The root directory, held to what every other inode a walk or a lookup reaches is held to
    /// for its own sake. No entry leads to it, so there is no recorded type to hold it to, and
    /// what it has to be is a directory, which each caller asks. `path` is the root's own, empty,
    /// where the read names what it keeps by path.
    ///
    /// Every read that begins at the root begins here.
    fn root_inode(&mut self, path: Option<&[u8]>) -> Result<Inode, ReadError> {
        let root = self.inode_reached(ROOT_INO, path)?;
        self.hold_flags(ROOT_INO, &root, path)?;
        Ok(root)
    }

    /// Hold inode `number`, which is `inode`, to carrying no encrypt flag where the
    /// filesystem's features give the flag no meaning. It is a fault in the inode, met where
    /// the inode is reached rather than where its content is first read.
    fn hold_flags(
        &mut self,
        number: u32,
        inode: &Inode,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        if inode.flags.contains(InodeFlags::ENCRYPT)
            && self.feature.incompat.bits() & INCOMPAT_ENCRYPT == 0
        {
            let fault = ReadError::FlagWithoutFeature {
                inode: number,
                flag: "encrypt",
            };
            self.pass_named(fault, number, path)?;
        }
        Ok(())
    }

    /// Where the type `recorded` by an entry naming inode `inode` is not the one its `mode`
    /// gives it, on a filesystem whose entries record types. An entry that records none says
    /// nothing to disagree with.
    fn entry_type_fault(&self, inode: u32, recorded: FileType, mode: u16) -> Option<ReadError> {
        let agrees = !self.feature.has_filetype()
            || recorded == FileType::Unknown
            || recorded == FileType::from_mode(mode);
        (!agrees).then(|| ReadError::DirEntryType {
            inode,
            recorded: recorded.to_u8(),
        })
    }

    /// Reject a directory entry naming an inode the filesystem does not have, or one it keeps
    /// for itself.
    ///
    /// An entry's inode number is a reference like a block pointer, and the superblock's
    /// inode count is what bounds it. Inodes are numbered from one, and the zero an
    /// unused slot carries names nothing at all, so it is not a reference and never
    /// reaches here.
    fn check_dir_entry_inode(&self, inode: u32) -> Result<(), ReadError> {
        if inode > self.sb.inodes_count {
            return Err(ReadError::DirEntryNoSuchInode { inode });
        }
        // The root's own number is below the first an ordinary file takes, and its `.` and `..`
        // name it, as a `..` does in each directory of the root.
        if inode < self.sb.first_ino && inode != ROOT_INO {
            return Err(ReadError::DirEntryReservedInode { inode });
        }
        Ok(())
    }

    /// Map an inode's logical blocks to physical ones, in logical order, with a zero
    /// standing for a block that reads as zeros without occupying any.
    ///
    /// This is the one place that decides how an inode maps its blocks. An inode with
    /// [`InodeFlags::EXTENTS`] roots an extent tree; every other inode uses the classic
    /// direct/indirect map, which is how ext2 and ext3 map every file, and how ext4
    /// still maps the resize inode. Reading the second as the first finds an extent
    /// header where a block number lives and calls a healthy filesystem corrupt.
    ///
    /// The map holds one entry per logical block the file's size covers, so it is
    /// bounded by that size — not by the blocks physically present. A hole costs no
    /// block on disk, so a sparse file's size can far exceed the filesystem it lives
    /// on, and its logical offsets can too; bounding the map by the physical block
    /// count would truncate such a file or reject a valid high-offset extent. The
    /// bound is instead the 2^32-block logical ceiling ([`MAX_LOGICAL_BLOCKS`]), so a
    /// self-consistent image claiming a large sparse file drives an allocation up to
    /// that claimed size. Each physical block *number* the map records is still
    /// checked against the filesystem's block count.
    ///
    /// A *directory* is the exception, and is bounded by the blocks the image physically
    /// holds. A directory is never sparse — the pinned `e2fsck` faults one with a block its map
    /// leaves out (observed) — so one claiming more blocks than the filesystem has is malformed
    /// whatever its size field says, and reading it as though it might be sparse would let
    /// a two-byte edit to `i_size` drive a map of billions of entries. That bound is
    /// loss-free on any well-formed image, where a directory's blocks are blocks that
    /// exist.
    ///
    /// A hostile `i_size` and a genuine sparse file are the same shape — a small
    /// physical footprint under a large logical size — so for a regular file this
    /// materialization trusts the declared size, and a whole-file read through
    /// [`read_data`](Self::read_data) allocates in proportion to it. The forensic
    /// [`scan`](Self::scan) path never materializes a file's map at all, and bounds what
    /// it collects, so it is the bounded way to inspect an untrusted image.
    ///
    /// # Errors
    ///
    /// [`ReadError::OutOfRange`] if the mapping names a block outside the filesystem;
    /// [`ReadError::BadExtentTree`] if an extent tree is cyclic or too deep;
    /// [`ReadError`] variants if a mapping block cannot be read.
    fn data_blocks(&mut self, inode: &Inode) -> Result<Vec<u64>, ReadError> {
        if is_inline(inode) {
            return Ok(Vec::new());
        }
        let want = self.logical_block_count(inode);
        self.map_window(inode, 0, want, &mut Vec::new())
    }

    /// Map directory `inode`'s blocks and hold its size to them.
    ///
    /// The size says how many blocks a listing reads and the map says which, and on a sound
    /// directory the two are one account: the size is whole blocks, each of them mapped, and
    /// none is mapped after the last. Where they differ, what is here is both: the blocks the
    /// size covers, by their logical place, and the ones mapped past it, so a read that goes
    /// on past the fault still reaches every entry the directory's blocks hold. A map that
    /// stops reading part-way gives the blocks before it does, and the same is true of them.
    ///
    /// A map that leaves out more than [`HOLES_PLACED`] of the blocks the size covers has the
    /// ones after them among those mapped past it: listed, and at no place of an index.
    ///
    /// An inline directory has no blocks, and its size is what it keeps inline.
    fn directory_map(&mut self, inode: &Inode) -> DirectoryMap {
        if is_inline(inode) {
            // What the two regions hold between them is the size, to the byte: the pinned
            // `e2fsck` sets any other (observed).
            let held = inline_extension(inode).map(|rest| inode.block.len() + rest.len());
            let fault = match held {
                Ok(held) if held as u64 != inode.size => Some(ReadError::SizeDisagreesWithMap {
                    size: inode.size,
                    fault: "is not what the directory keeps inline",
                }),
                // Regions that do not read are reported where they are read.
                _ => None,
            };
            return DirectoryMap {
                blocks: Vec::new(),
                past: Vec::new(),
                fault,
                claimed: 0,
                doubts: Vec::new(),
            };
        }
        let size_covers = self.logical_block_count(inode);
        let covered = size_covers as u64;
        // A sound directory maps no more blocks than there are, so this many and one more is
        // as far as a map is worth following.
        let most = usize::try_from(self.materialized_block_bound()).unwrap_or(usize::MAX);
        let mapped = self.mapped_from(inode, 0, most.saturating_add(1), None);
        let mut doubts = mapped.doubts;
        doubts.retain(|doubt| doubt.blocks.start < covered);
        // The size is a number the image gives, and what is built here follows the blocks that
        // are there.
        let claimed = mapped.blocks.len() as u64 + mapped.nodes;
        let mut blocks = vec![0u64; size_covers.min(mapped.blocks.len() + HOLES_PLACED)];
        let mut past = Vec::new();
        let mut past_size = false;
        for (logical, phys) in mapped.blocks {
            past_size |= logical >= covered;
            match blocks.get_mut(usize::try_from(logical).unwrap_or(usize::MAX)) {
                Some(place) => *place = phys,
                None => past.push(phys),
            }
        }
        let size = inode.size;
        let whole = offset_of(0, covered, self.block_size as u64) == Some(size);
        let fault = mapped.fault.or_else(|| {
            let fault = if size == 0 {
                "leaves the directory no block, and every directory has one"
            } else if !size.is_multiple_of(self.block_size as u64) {
                "is no whole number of blocks, which a directory's is"
            } else if !whole {
                "is more than the filesystem's blocks hold, and a directory has no holes"
            } else if past_size {
                "ends before a block the directory maps"
            } else if blocks.len() < size_covers || blocks.contains(&0) {
                "covers a block the directory maps to none"
            } else {
                return None;
            };
            Some(ReadError::SizeDisagreesWithMap { size, fault })
        });
        DirectoryMap {
            claimed,
            blocks,
            past,
            fault,
            doubts,
        }
    }

    /// What the size of `inode`, which is no directory, leaves out of what it maps, or passes
    /// the reach of.
    ///
    /// One block beginning exactly at the size is not a disagreement, and neither is an
    /// uninitialized extent wherever it lies: that is room set aside for data the file does
    /// not hold yet.
    ///
    /// An inode the last driver left for the next mount to finish with may have had its size
    /// cut and its blocks not yet, so nothing is asked of one the filesystem's orphans name
    /// ([`orphans`](Self::orphans)).
    fn file_size_fault(&mut self, inode: &Inode) -> Result<Option<ReadError>, ReadError> {
        let size = inode.size;
        let tail_of = (inode.number != 0).then_some(inode.number);
        // A device, a pipe and a socket have no content and no size, and the pinned `e2fsck`
        // sets one that does to none (observed). A link keeps its target in one block where it
        // keeps it in any.
        if !is_regular(inode) {
            let fault = if is_symlink(inode) && maps_data(inode) {
                let past = self.mapped_from(inode, 1, 1, tail_of);
                if let Some(fault) = past.fault {
                    return Err(fault);
                }
                (!past.blocks.is_empty()).then_some("ends before a block the link maps")
            } else {
                let contentless = names_a_file_type(inode.mode) && !is_dir(inode);
                (size != 0 && contentless && !is_symlink(inode))
                    .then_some("is one no device, pipe or socket has")
            };
            return Ok(fault.map(|fault| ReadError::SizeDisagreesWithMap { size, fault }));
        }
        if self.orphans().contains(&inode.number) {
            return Ok(None);
        }
        if size > self.largest_file(inode) {
            return Ok(Some(ReadError::SizeDisagreesWithMap {
                size,
                fault: "is past the end of what a file's blocks reach",
            }));
        }
        if is_inline(inode) {
            return Ok(None);
        }
        // A file more than one name reaches is asked once, however many names a tree reaches
        // it by.
        let shared = inode.links_count > 1 && inode.number != 0;
        if shared && let Some(verdict) = self.tail_verdicts.get(&inode.number) {
            return verdict.clone();
        }
        let past = self.mapped_from(inode, size / self.block_size as u64 + 1, 1, tail_of);
        let verdict = match past.fault {
            Some(fault) => Err(fault),
            None => Ok(
                (!past.blocks.is_empty()).then_some(ReadError::SizeDisagreesWithMap {
                    size,
                    fault: "ends before a block the file maps",
                }),
            ),
        };
        if shared {
            self.tail_verdicts.insert(inode.number, verdict.clone());
        }
        verdict
    }

    /// Hold the mapping block `block`, which the size check of inode `owner` is about to read,
    /// to being one no other inode's map holds.
    ///
    /// A size check reads the end of a file's map, and a block belongs to one map. So each
    /// block one has read is kept beside the inode it was read for, and a map reaching a block
    /// another inode's did is [`ReadError::MappingBlockShared`] before the block is read. That
    /// is what bounds the reading of the files' map tails together by the blocks the image
    /// holds: a tree that every inode of an image roots at is read once, and not once for each
    /// of them.
    fn claim_tail_node(&mut self, block: u64, owner: u32) -> Result<(), ReadError> {
        match self.tail_nodes.entry(block) {
            std::collections::hash_map::Entry::Occupied(held) if *held.get() != owner => {
                Err(ReadError::MappingBlockShared { block })
            }
            std::collections::hash_map::Entry::Occupied(_) => Ok(()),
            std::collections::hash_map::Entry::Vacant(place) => {
                place.insert(owner);
                Ok(())
            }
        }
    }

    /// Refuse a node whose size and map disagree, or whose map does not read, where the policy
    /// refuses it.
    ///
    /// A map that does not read is a file whose content does not, which a lenient walk has no
    /// reason to stop at: the name, its metadata and every file after it are still there. The
    /// read of the content meets the fault again.
    ///
    /// What is kept is the inode's, as a scan names it: a size that disagrees with the map is
    /// the inode's, and a map that does not read is its extent tree's or, for a classic map,
    /// its own. Kept the same way wherever the size is held, it is kept once.
    fn hold_file_size(&mut self, inode: &Inode) -> Result<(), ReadError> {
        let (fault, anomaly) = match self.file_size_fault(inode) {
            Ok(None) => return Ok(()),
            Ok(Some(fault)) => {
                let anomaly = anomaly_at_inode(&fault, inode.number);
                (fault, anomaly)
            }
            Err(fault) => {
                let anomaly = anomaly_in_mapping(&fault, inode.number, map_category(inode));
                (fault, anomaly)
            }
        };
        match TreeError::from(fault.clone()) {
            TreeError::Malformed { .. } => self.pass_as(anomaly, fault),
            // The source failed, or the map is kept in a way this reader does not follow.
            _ => Err(fault),
        }
    }

    /// The inodes a mount is still to finish with, read once: the list the superblock heads,
    /// each inode naming the next in its deletion time, and the entries of the orphan file
    /// where its feature bit says it holds some (documented). Each is bounded by what the image
    /// holds: the list by the inodes the source has room for, and a repeat ends it; the file
    /// by the blocks the image holds. What does not read ends what it was part of.
    fn orphans(&mut self) -> &HashSet<u32> {
        if self.orphans.is_none() {
            let mut found = HashSet::new();
            if self.orphans_pending() {
                let most = self.source_len() / u64::from(self.sb.inode_size.max(128));
                let mut next = get_u32(&self.sb_raw, LAST_ORPHAN_OFFSET);
                while next != 0 && (found.len() as u64) < most && found.insert(next) {
                    next = match self.inode_raw(next) {
                        Ok(raw) => get_u32(&raw, 0x14),
                        Err(_) => 0,
                    };
                }
                if self.feature.ro_compat.bits() & RO_COMPAT_ORPHAN_PRESENT != 0 {
                    self.orphan_file_entries(&mut found);
                }
            }
            self.orphans = Some(found);
        }
        self.orphans.get_or_insert_with(HashSet::new)
    }

    /// Add the inodes the orphan file's blocks name to `found`.
    fn orphan_file_entries(&mut self, found: &mut HashSet<u32>) {
        let Ok(raw) = self.inode_raw(self.sb.orphan_file_inum) else {
            return;
        };
        let Ok(inode) = self.parse_inode(self.sb.orphan_file_inum, &raw) else {
            return;
        };
        if inode.size.div_ceil(self.block_size as u64) > self.materialized_block_bound() {
            return;
        }
        let Ok(blocks) = self.data_blocks(&inode) else {
            return;
        };
        for phys in blocks.into_iter().filter(|&phys| phys != 0) {
            let Ok(block) = self.block(phys) else {
                continue;
            };
            let entries = &block[..orphan_entries_len(block.len())];
            found.extend(
                entries
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&entry| u32::from_le_bytes(entry))
                    .filter(|&number| number != 0),
            );
        }
    }

    /// Whether the filesystem records inodes a mount is still to finish with: deleted while
    /// open, or cut short part-way. The superblock heads a list of them, and with
    /// `orphan_file` a feature bit says the file of them holds some (documented).
    fn orphans_pending(&self) -> bool {
        get_u32(&self.sb_raw, LAST_ORPHAN_OFFSET) != 0
            || self.feature.ro_compat.bits() & RO_COMPAT_ORPHAN_PRESENT != 0
    }

    /// The largest size regular file `inode` can record.
    ///
    /// An extent addresses a logical block in 32 bits, and the size stays below the end of
    /// the last (documented: a file under extents is at most 2^32 blocks). A block map
    /// reaches its direct blocks and three levels of indirection, and an inline file is held
    /// to the same. The pinned `e2fsck` takes a size up to each and refuses the next byte,
    /// at 1, 2 and 4 KiB blocks (observed).
    fn largest_file(&self, inode: &Inode) -> u64 {
        let bs = self.block_size as u64;
        if inode.flags.contains(InodeFlags::EXTENTS) {
            return MAX_LOGICAL_BLOCKS.saturating_mul(bs) - 1;
        }
        let per_block = bs / 4;
        let reach = (1..=INDIRECT_LEVELS).fold(DIRECT_BLOCKS as u64, |sum, level| {
            sum.saturating_add(per_block.saturating_pow(level))
        });
        reach.saturating_mul(bs)
    }

    /// The blocks `inode` maps to data at or after logical block `from`, at most `most` of
    /// them.
    ///
    /// Only the mapping structures from `from` on are followed, and none once `most` blocks are
    /// found, so asking after the end of a file costs a read of the end of its map. Each mapping
    /// block is followed once: one the map names again is [`ReadError::MappingBlockShared`],
    /// which is what bounds the reading of a map built to have no end. `tail_of` names the
    /// inode whose size check this is, where it is one, and each mapping block read is then
    /// held to being no other inode's ([`claim_tail_node`](Self::claim_tail_node)), which is
    /// what bounds the reading of many maps built to share one end.
    fn mapped_from(
        &mut self,
        inode: &Inode,
        from: u64,
        most: usize,
        tail_of: Option<u32>,
    ) -> Mapped {
        let mut blocks = Vec::new();
        let mut doubts = Vec::new();
        let (read, nodes) = if !maps_data(inode) {
            (Ok(()), 0)
        } else if inode.flags.contains(InodeFlags::EXTENTS) {
            let mut leaves = Vec::new();
            let mut walk = TreeWalk::new(inode, self.seal_of(inode), tail_of, most as u64);
            let read = self.walk_extent_node(
                &inode.block,
                None,
                &(0..u64::MAX),
                &(from..u64::MAX),
                &mut walk,
                &mut leaves,
            );
            for leaf in leaves.into_iter().filter(|leaf| leaf.initialized) {
                let lo = u64::from(leaf.block);
                let held = (from.saturating_sub(lo)..u64::from(leaf.len))
                    .map(|at| (lo + at, leaf.start + at));
                blocks.extend(held.take(most - blocks.len()));
            }
            doubts = walk.doubts;
            (read, walk.visited.len())
        } else {
            let mut nodes = HashMap::new();
            let reach = Reach {
                window: from..u64::MAX,
                most,
                tail_of,
            };
            let mut found = Found {
                nodes: &mut nodes,
                place: &mut |logical, physical| blocks.push((logical, physical)),
                left: most,
                doubts: &mut doubts,
            };
            let read = self.block_map_in(inode, &reach, &mut found);
            (read, nodes.len())
        };
        Mapped {
            blocks,
            nodes: nodes as u64,
            fault: read.err(),
            doubts,
        }
    }

    /// Follow an inode's classic block map as far as `reach` asks: twelve direct pointers, then
    /// one, two, and three levels of indirection, each level covering `per_block^level` logical
    /// blocks after the last.
    ///
    /// A zero pointer is a hole, at every level — a hole in an indirect pointer means every
    /// block that indirect block would have mapped is a hole too, which is how a sparse ext2
    /// file stores a gigabyte of nothing in one word. A level whose span lies outside the
    /// window is skipped without reading its blocks at all.
    fn block_map_in(
        &mut self,
        inode: &Inode,
        reach: &Reach,
        found: &mut Found<'_>,
    ) -> Result<(), ReadError> {
        let direct = DIRECT_BLOCKS as u64;
        for i in reach.window.start..direct.min(reach.window.end) {
            let ptr = u64::from(get_u32(&inode.block, i as usize * 4));
            if ptr != 0 && found.left > 0 {
                self.check_block(ptr)?;
                found.take(i, ptr);
            }
        }
        let mut base = direct;
        for level in 1..=INDIRECT_LEVELS {
            let slot = DIRECT_BLOCKS + level as usize - 1;
            let root = u64::from(get_u32(&inode.block, slot * 4));
            self.indirect_in(root, level, base, reach, found)?;
            base = base.saturating_add((self.block_size as u64 / 4).saturating_pow(level));
        }
        Ok(())
    }

    /// [`block_map_in`](Self::block_map_in), through the indirect block `block`, `level` levels
    /// deep, whose own span begins at logical block `base`.
    ///
    /// The recursion is at most [`INDIRECT_LEVELS`] deep by construction, and a slot whose span
    /// misses the window is skipped without descending into it — so a crafted map can neither
    /// exhaust the stack nor drive reads without bound, and a window deep into a sparse file
    /// costs one read per level rather than a walk of everything before it. A mapping block is
    /// in one place of one map, so one met at a second is [`ReadError::MappingBlockShared`]
    /// before it is read: what it maps at one of the two is not what the file holds there.
    fn indirect_in(
        &mut self,
        block: u64,
        level: u32,
        base: u64,
        reach: &Reach,
        found: &mut Found<'_>,
    ) -> Result<(), ReadError> {
        let per_block = self.block_size as u64 / 4;
        let std::ops::Range { start, end } = reach.window;
        let past = base.saturating_add(per_block.saturating_pow(level));
        if block == 0 || past <= start || base >= end || found.left == 0 {
            return Ok(());
        }
        if *found.nodes.entry(block).or_insert((base, level)) != (base, level) {
            return Err(ReadError::MappingBlockShared { block });
        }
        if let Some(owner) = reach.tail_of {
            self.claim_tail_node(block, owner)?;
        }
        let buf = self.block(block)?;
        // What one slot of this block covers: a slot of a single-indirect block is one
        // logical block, and each further level multiplies by the pointers a block holds.
        let span = per_block.saturating_pow(level - 1);
        // The slots whose spans meet the window.
        let slots = start.saturating_sub(base) / span
            ..end.saturating_sub(base).div_ceil(span).min(per_block);
        self.doubt_slots(block, slots.clone(), base, span, found.doubts);
        for i in slots {
            if found.left == 0 {
                break;
            }
            let ptr = u64::from(get_u32(&buf, i as usize * 4));
            let lo = base.saturating_add(i.saturating_mul(span));
            if level > 1 {
                self.indirect_in(ptr, level - 1, lo, reach, found)?;
            } else if ptr != 0 {
                self.check_block(ptr)?;
                found.take(lo, ptr);
            }
        }
        Ok(())
    }

    /// Give `doubts` what the slots `slots` of the indirect block `block` map, where they are in
    /// listed bytes: each slot maps `span` logical blocks, and the first slot's begin at `base`.
    /// A slot that holds zero there is one of them, since what it held is not known.
    fn doubt_slots(
        &self,
        block: u64,
        slots: std::ops::Range<u64>,
        base: u64,
        span: u64,
        doubts: &mut Vec<Doubt>,
    ) {
        /// The size of one slot.
        const SLOT: u64 = 4;
        let len = slots.end.saturating_sub(slots.start) * SLOT;
        for met in self.listed_in_block(block, slots.start * SLOT, len) {
            let first = slots.start + met.at / SLOT;
            let last = slots.start + (met.at + met.range.length).div_ceil(SLOT);
            let at = |slot: u64| base.saturating_add(slot.saturating_mul(span));
            doubts.push(Doubt {
                blocks: at(first)..at(last),
                range: met.range,
            });
        }
    }

    /// The blocks the image can actually hold: the filesystem's own block count, bounded
    /// by the blocks the source is long enough to carry.
    ///
    /// This is the ceiling on any structure that is *not* sparse — a directory, the orphan
    /// file — whose logical extent is therefore a physical one. Both terms matter: the
    /// first is the filesystem's own account of itself, and the second is the only one a
    /// crafted superblock cannot inflate.
    fn materialized_block_bound(&mut self) -> u64 {
        self.sb
            .blocks_count
            .min(self.source_len() / self.block_size as u64)
    }

    /// Add the blocks a directory claims to `spent`, and say whether the sum is still within
    /// the blocks the image holds.
    ///
    /// No block belongs to two directories, so on a sound filesystem they together claim no
    /// more blocks than there are. A sum past that is directories sharing their blocks, and
    /// reading each costs what it claims: a read per block it names. Held to the sum, what
    /// every directory of an image costs together is the image.
    fn spend_directory_blocks(&mut self, spent: &mut u64, claimed: u64) -> bool {
        *spent = spent.saturating_add(claimed);
        *spent <= self.materialized_block_bound()
    }

    /// How many logical blocks an inode's size covers — the length of the map
    /// [`data_blocks`](Self::data_blocks) builds for it.
    ///
    /// The classic map is positional and carries no length of its own, so this is what
    /// says where it ends; for an extent tree it is what extends a file whose final blocks
    /// are a hole the tree does not name. It is a logical count, capped at the logical
    /// ceiling and not at the physical block count — that is what keeps a sparse file
    /// whole — except for a directory, which holds no holes and so cannot span more blocks
    /// than the image has.
    fn logical_block_count(&mut self, inode: &Inode) -> usize {
        let want = usize::try_from(
            inode
                .size
                .div_ceil(self.block_size as u64)
                .min(MAX_LOGICAL_BLOCKS),
        )
        .unwrap_or(usize::MAX);
        if is_dir(inode) {
            let bound = self.materialized_block_bound();
            return want.min(usize::try_from(bound).unwrap_or(usize::MAX));
        }
        want
    }

    /// The logical-to-physical map of `count` logical blocks beginning at logical block
    /// `first`, with a zero standing for a block that reads as zeros without occupying
    /// any. The returned map is exactly `count` long.
    ///
    /// This is the one place that decides how an inode maps its blocks, and it is windowed
    /// so that reading part of a file costs part of a map: only the mapping structures the
    /// window touches are read, so a block far into a file is reached through the indirect
    /// blocks above it rather than by materializing everything before it. A caller that
    /// needs only the head of a file — the journal's superblock is its first block — asks
    /// for a window of one.
    ///
    /// Pointers outside the window are neither read nor validated: a read validates the
    /// map it follows. The forensic [`scan`](Self::scan) is what validates a whole map.
    ///
    /// `doubts` is given the blocks of the window that listed bytes place, whether or not the
    /// map reads.
    fn map_window(
        &mut self,
        inode: &Inode,
        first: usize,
        count: usize,
        doubts: &mut Vec<Doubt>,
    ) -> Result<Vec<u64>, ReadError> {
        // Not every inode's `i_block` area holds block pointers. A *fast* symlink keeps
        // its target string there, and a device node its major and minor; reading either
        // as a mapping interprets a filename or a device number as block numbers.
        if count == 0 || !maps_data(inode) {
            return Ok(Vec::new());
        }
        // Zero-filled, so every hole the walk below leaves untouched already reads as one.
        let mut map = vec![0u64; count];
        if inode.flags.contains(InodeFlags::EXTENTS) {
            self.extent_window(inode, first, &mut map, doubts)?;
        } else {
            self.block_map_window(inode, first, &mut map, doubts)?;
        }
        Ok(map)
    }

    /// Place the part of an inode's extent tree that falls in the window.
    ///
    /// [`extent_leaves_in`](Self::extent_leaves_in) descends only the index entries whose
    /// subtrees the window meets, and has already checked every leaf's physical run against
    /// the block count — so placing a leaf here is a matter of its logical offset: a run is
    /// clipped to the window and a run entirely outside it is skipped.
    fn extent_window(
        &mut self,
        inode: &Inode,
        first: usize,
        map: &mut [u64],
        doubts: &mut Vec<Doubt>,
    ) -> Result<(), ReadError> {
        let end = first.saturating_add(map.len());
        let window = first as u64..end as u64;
        for leaf in self.extent_leaves_in(inode, window, doubts)? {
            let lo = leaf.block as usize;
            let hi = lo.saturating_add(leaf.len as usize);
            // An uninitialized run occupies blocks but holds no data: it reads back as
            // zeros, exactly as a hole does, so it is left as one.
            if hi <= first || lo >= end || !leaf.initialized {
                continue;
            }
            for logical in lo.max(first)..hi.min(end) {
                map[logical - first] = leaf.start + (logical - lo) as u64;
            }
        }
        Ok(())
    }

    /// Place the part of an inode's classic block map that falls in the window, as
    /// [`block_map_in`](Self::block_map_in) follows it. A hole is left as the zero the map
    /// begins with.
    ///
    /// Each mapping block is held to where the windows of this file before it met it, so a map
    /// that names one twice is refused at the second place whichever window that is in.
    fn block_map_window(
        &mut self,
        inode: &Inode,
        first: usize,
        map: &mut [u64],
        doubts: &mut Vec<Doubt>,
    ) -> Result<(), ReadError> {
        let first = first as u64;
        let mut followed = std::mem::take(&mut self.followed);
        let of = Some((inode.number, inode.block));
        if followed.of != of {
            followed = FollowedMap {
                of,
                nodes: HashMap::new(),
            };
        }
        let reach = Reach {
            window: first..first.saturating_add(map.len() as u64),
            most: map.len(),
            tail_of: None,
        };
        let mut found = Found {
            nodes: &mut followed.nodes,
            // Inside the window, whose length is the map's.
            place: &mut |logical, physical| map[(logical - first) as usize] = physical,
            left: reach.most,
            doubts,
        };
        let read = self.block_map_in(inode, &reach, &mut found);
        self.followed = followed;
        read
    }

    /// Validate every pointer in an inode's classic map without materializing it: each
    /// direct, indirect, and data-block pointer must name a block the filesystem has.
    ///
    /// This is the classic-map counterpart to
    /// [`scan_extent_node`](Self::scan_extent_node): a forensic walk that checks the
    /// structure a read would follow but allocates nothing per logical block, so a
    /// hostile `i_size` cannot turn a scan into the runaway allocation materializing
    /// the full hole-padded map would be. The walk reads each indirect block once — a
    /// block reached twice is a cyclic or fan-out map, reported and not followed again — and
    /// is [`INDIRECT_LEVELS`] deep by construction, so it is bounded by the blocks the
    /// filesystem actually holds.
    fn scan_block_map(
        &mut self,
        inode: &Inode,
        mapped: &mut MappedBlocks<'_>,
        visited: &mut HashSet<u64>,
    ) -> Result<(), ReadError> {
        for i in 0..DIRECT_BLOCKS {
            let ptr = u64::from(get_u32(&inode.block, i * 4));
            if ptr != 0 {
                mapped.hold_data(ptr, 1);
                self.check_block(ptr)?;
            }
        }
        for level in 1..=INDIRECT_LEVELS {
            let slot = DIRECT_BLOCKS + level as usize - 1;
            let root = u64::from(get_u32(&inode.block, slot * 4));
            self.scan_indirect(root, level, mapped, visited)?;
        }
        Ok(())
    }

    /// Validate the pointers an indirect block maps, `level` levels deep, reading each
    /// indirect block once. A zero pointer is a hole and names no block.
    fn scan_indirect(
        &mut self,
        block: u64,
        level: u32,
        mapped: &mut MappedBlocks<'_>,
        visited: &mut HashSet<u64>,
    ) -> Result<(), ReadError> {
        if block == 0 {
            return Ok(());
        }
        mapped.hold_own(block);
        // A repeated indirect block is a cycle or fan-out, not a map: validated once, it
        // is not walked again, so a crafted map cannot fan the walk out without bound. It
        // is this map's fault where it is met again, in this inode or after another.
        if !visited.insert(block) {
            return Err(ReadError::MappingBlockShared { block });
        }
        // The pointer at this block is bounded by the read of it; the ones it holds are
        // bounded below, where they are validated without being read.
        let buf = self.block(block)?;
        let per_block = self.block_size / 4;
        for i in 0..per_block {
            let ptr = u64::from(get_u32(&buf, i * 4));
            if level == 1 {
                if ptr != 0 {
                    mapped.hold_data(ptr, 1);
                    self.check_block(ptr)?;
                }
            } else {
                self.scan_indirect(ptr, level - 1, mapped, visited)?;
            }
        }
        Ok(())
    }

    /// Read the full contents of a regular file or slow symlink, truncated to the
    /// inode's size. Works from whichever mapping the inode carries.
    ///
    /// The returned buffer is the inode's whole logical size, holes materialized as
    /// zeros, so this allocates in proportion to `i_size`. On an untrusted image that
    /// size is attacker-controlled and a genuine sparse file is indistinguishable in
    /// shape from a crafted one, so a large declared size drives a large allocation
    /// either way: this method trusts `i_size`. To inspect an image this crate did not
    /// write without materializing its files, use [`scan`](Self::scan), which allocates
    /// nothing per logical block.
    ///
    /// [`Limits::max_file_bytes`] is what withdraws that trust: a file larger than the cap
    /// is [`ReadError::FileTooLarge`] rather than a shortened buffer, so a truncated read
    /// can never be mistaken for a whole one. To read part of a file deliberately, use
    /// [`read_into`](Self::read_into), which is bounded by the buffer given to it and
    /// reports how much of it was filled; to read a large file without holding it, use
    /// [`read_data_to`](Self::read_data_to).
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the file is larger than [`Limits::max_file_bytes`];
    /// [`ReadError::Io`] of kind [`OutOfMemory`](std::io::ErrorKind::OutOfMemory) if the
    /// allocator has no room for it; other [`ReadError`] variants if the mapping or a data
    /// block cannot be read.
    pub fn read_data(&mut self, inode: &Inode) -> Result<Vec<u8>, ReadError> {
        // There is no structural bound to apply here, and that is a fact about the
        // format rather than a gap. A sparse file's holes cost no blocks, so a file whose
        // logical size dwarfs the filesystem holding it is well-formed and must read back
        // at its full size — which makes a legitimate all-hole file and a crafted `i_size`
        // the same shape from the outside. So this trusts `i_size`, as its documentation
        // says, and the only cap is the one a caller sets.
        let want = self.whole_file_len(inode)?;
        usize::try_from(want).map_err(|_| ReadError::FileTooLarge {
            size: want,
            limit: usize::MAX as u64,
        })?;
        let mut data = crate::io::file_buffer(want)?;
        // The read is bounded by the buffer, which is bounded by the cap checked above, so
        // the mapping it builds is bounded with it: eight bytes per logical block of the
        // window, never one per block the size claims.
        let filled = self.read_into(inode, 0, &mut data)?;
        data.truncate(filled);
        Ok(data)
    }

    /// Stream the full contents of a regular file or slow symlink to `out`, returning the
    /// bytes written.
    ///
    /// This is [`read_data`](Self::read_data) without holding the file: the contents are
    /// written out a window at a time, so memory is a fixed working set rather than the
    /// file's size — which is what extracting a multi-gigabyte file out of an image needs.
    /// Holes are written as zeros, exactly as they read.
    ///
    /// The same [`Limits::max_file_bytes`] cap applies, since what it expresses is distrust
    /// of the declared size rather than a memory bound.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the file is larger than [`Limits::max_file_bytes`];
    /// [`ReadError::Io`] if `out` cannot be written; other [`ReadError`] variants if the
    /// mapping or a data block cannot be read.
    pub fn read_data_to(&mut self, inode: &Inode, mut out: impl Write) -> Result<u64, ReadError> {
        self.passed.begin_content();
        self.refuse_ciphertext(inode)?;
        // The cap a whole-file read applies, applied first whatever holds the content.
        let want = self.whole_file_len(inode)?;
        self.hold_file_size(inode)?;
        let bs = self.block_size as u64;
        let zeros = vec![0u8; self.block_size];
        if is_inline(inode) {
            // The stored bytes, then zeros to the size, a block of them at a time.
            let content = self.inline_stored(inode)?;
            self.hold_reached(inode, 0..want, &[])?;
            out.write_all(&content)?;
            let mut written = content.len() as u64;
            while written < want {
                let take = (want - written).min(bs) as usize;
                out.write_all(&zeros[..take])?;
                written += take as u64;
            }
            return Ok(written);
        }
        let mut written = 0u64;
        // One window's map at a time, so the map is a fixed cost however large the file:
        // `MAP_WINDOW_BLOCKS` entries of eight bytes each. The windows are walked in order,
        // so each costs one pass over the inode's mapping structures — a few block reads
        // for an extent tree, the indirect blocks the window covers for a classic map.
        while written < want {
            let first = usize::try_from(written / bs).unwrap_or(usize::MAX);
            let remaining_blocks = (want - written).div_ceil(bs);
            let count = usize::try_from(remaining_blocks.min(MAP_WINDOW_BLOCKS as u64))
                .unwrap_or(MAP_WINDOW_BLOCKS);
            let mut doubts = Vec::new();
            let map = self.map_window(inode, first, count, &mut doubts);
            self.hold_reached(inode, written..want, &doubts)?;
            let map = map?;
            self.hold_contents(&map, first, written..want)?;
            // Blocks that sit next to each other on disk are read as one run; the rest —
            // holes, lone blocks, and a run not wholly in reach — a block at a time.
            for run in runs(&map, self.max_run_blocks()) {
                if let Some(bytes) = self.read_run(&run)? {
                    let take = usize::try_from((want - written).min(bytes.len() as u64))
                        .unwrap_or(bytes.len());
                    out.write_all(&bytes[..take])?;
                    written += take as u64;
                } else {
                    for &phys in &map[run.at..run.at + run.len] {
                        let left = want - written;
                        let take = usize::try_from(left.min(bs)).unwrap_or(self.block_size);
                        if phys == 0 {
                            // A hole: it reads as zeros without occupying a block to read.
                            out.write_all(&zeros[..take])?;
                        } else {
                            let block = self.block(phys)?;
                            out.write_all(&block[..take])?;
                        }
                        written += take as u64;
                        if written >= want {
                            break;
                        }
                    }
                }
                if written >= want {
                    break;
                }
            }
        }
        Ok(written)
    }

    /// Read a file's bytes at `offset` into `buf`, returning how many were filled.
    ///
    /// This is the ranged read the whole-file forms are built on: it fills at most
    /// `buf.len()` bytes and stops at the file's logical size, so a short return means the
    /// range reached the end of the file rather than that anything was dropped. An `offset`
    /// at or past the size fills nothing. Holes are filled with zeros, exactly as they
    /// read.
    ///
    /// Everything it allocates is bounded by `buf`: the logical-to-physical map covers the
    /// window the buffer spans and no more, so a hostile `i_size` costs the caller nothing
    /// beyond the buffer they chose. [`Limits::max_file_bytes`] therefore does not apply
    /// here — the buffer *is* the bound — and the mapping structures are followed only for
    /// the window, so blocks outside it are neither read nor validated.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if the mapping or a data block cannot be read.
    pub fn read_into(
        &mut self,
        inode: &Inode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.passed.begin_content();
        self.refuse_ciphertext(inode)?;
        if is_inline(inode) {
            let content = self.inline_stored(inode)?;
            if offset >= inode.size {
                return Ok(0);
            }
            // The range's share of the stored bytes, and zeros for the rest of it up to the
            // size.
            let fill = usize::try_from(inode.size - offset)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            // The end of the file is where its size is the answer, as it is for one in blocks.
            if offset.saturating_add(fill as u64) == inode.size {
                self.hold_file_size(inode)?;
            }
            let from = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(content.len());
            self.hold_reached(inode, offset..offset.saturating_add(fill as u64), &[])?;
            let stored = (content.len() - from).min(fill);
            buf[..stored].copy_from_slice(&content[from..from + stored]);
            buf[stored..fill].fill(0);
            return Ok(fill);
        }
        let size = self.file_len(inode);
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let bs = self.block_size as u64;
        let want = (size - offset).min(buf.len() as u64);
        // The window is the logical blocks the range touches: the block holding `offset`
        // through the one holding its last byte.
        let first = usize::try_from(offset / bs).unwrap_or(usize::MAX);
        let last = usize::try_from((offset + want - 1) / bs).unwrap_or(usize::MAX);
        let count = last - first + 1;
        // Where the range begins inside its first block, and so where each block's bytes
        // land in the buffer.
        let mut skip = usize::try_from(offset % bs).unwrap_or(0);
        let mut filled = 0usize;
        let want_len = usize::try_from(want).unwrap_or(usize::MAX);
        let mut doubts = Vec::new();
        let map = self.map_window(inode, first, count, &mut doubts);
        self.hold_reached(inode, offset..offset + want, &doubts)?;
        let map = map?;
        // The end of the file is where its size is the answer, so this is where the size is
        // held to the blocks behind it.
        if offset + want == size {
            self.hold_file_size(inode)?;
        }
        self.hold_contents(&map, first, offset..offset + want)?;
        // As in `read_data_to`: a run of adjacent blocks in one read, everything else a
        // block at a time.
        for run in runs(&map, self.max_run_blocks()) {
            if let Some(bytes) = self.read_run(&run)? {
                let take = (bytes.len() - skip).min(want_len - filled);
                buf[filled..filled + take].copy_from_slice(&bytes[skip..skip + take]);
                filled += take;
                skip = 0;
            } else {
                for &phys in &map[run.at..run.at + run.len] {
                    let take = (self.block_size - skip).min(want_len - filled);
                    if phys == 0 {
                        // A hole reads as zeros; the buffer is filled rather than left as it
                        // was, so a caller reusing one buffer never sees a previous read's
                        // bytes.
                        buf[filled..filled + take].fill(0);
                    } else {
                        let block = self.block(phys)?;
                        buf[filled..filled + take].copy_from_slice(&block[skip..skip + take]);
                    }
                    filled += take;
                    skip = 0;
                    if filled >= want_len {
                        break;
                    }
                }
            }
            if filled >= want_len {
                break;
            }
        }
        Ok(filled)
    }

    /// Hold a read that gives the bytes `given` of a file, as far as `map` names the blocks they
    /// are in, to the ranges the reader was told are bad. `map` is of the file's logical blocks
    /// from `first` on.
    fn hold_contents(
        &mut self,
        map: &[u64],
        first: usize,
        given: std::ops::Range<u64>,
    ) -> Result<(), ReadError> {
        if self.listed.is_empty() {
            return Ok(());
        }
        let bs = self.block_size as u64;
        for run in runs(map, usize::MAX) {
            if run.phys == 0 {
                continue;
            }
            // The file's own bytes of the run: a last block's tail past the end is none.
            let start = ((first + run.at) as u64).saturating_mul(bs);
            let lo = start.max(given.start);
            let hi = start
                .saturating_add((run.len as u64).saturating_mul(bs))
                .min(given.end);
            if lo < hi {
                let at = run.phys.saturating_mul(bs).saturating_add(lo - start);
                self.hold_content(at, hi - lo, lo)?;
            }
        }
        Ok(())
    }

    /// Hold the `len` bytes `at` bytes into the filesystem, which are a file's from byte `place`
    /// on, to the listed ranges.
    fn hold_content(&mut self, at: u64, len: u64, place: u64) -> Result<(), ReadError> {
        for piece in self.pieces(at, len) {
            let place = place + piece.into;
            self.passed
                .hold_content(self.policy, &self.listed, piece.stored, piece.len, place)?;
        }
        Ok(())
    }

    /// Hold what a read reached the bytes `given` of file `inode` by to the listed ranges: the
    /// inode, which leaves all of them in doubt, and the blocks of its map that led to `doubts`,
    /// each of which leaves in doubt the part it maps.
    fn hold_reached(
        &mut self,
        inode: &Inode,
        given: std::ops::Range<u64>,
        doubts: &[Doubt],
    ) -> Result<(), ReadError> {
        let record = self.listed_in_inode(inode.number)?;
        let record = record.into_iter().map(|met| met.range);
        let len = given.end.saturating_sub(given.start);
        self.passed
            .hold_made(self.policy, "the file's inode", record, given.start, len)?;
        let bs = self.block_size as u64;
        for doubt in doubts {
            let lo = doubt.blocks.start.saturating_mul(bs).max(given.start);
            let hi = doubt.blocks.end.saturating_mul(bs).min(given.end);
            if lo < hi {
                let range = std::iter::once(doubt.range.clone());
                let what = "the map of the file's blocks";
                self.passed
                    .hold_made(self.policy, what, range, lo, hi - lo)?;
            }
        }
        Ok(())
    }

    /// A file's logical size as a whole-file read sees it: the length
    /// [`file_len`](Self::file_len) reports, held to [`Limits::max_file_bytes`].
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the size exceeds the cap.
    fn whole_file_len(&mut self, inode: &Inode) -> Result<u64, ReadError> {
        let size = self.file_len(inode);
        if size > self.limits.max_file_bytes {
            return Err(ReadError::FileTooLarge {
                size,
                limit: self.limits.max_file_bytes,
            });
        }
        Ok(size)
    }

    /// The logical size of the data an inode maps.
    ///
    /// Three things narrow the inode's own size field. An inode whose block area holds
    /// something else — a fast symlink's target, a device's numbers — maps no data at all,
    /// whatever the field claims. A size past the 2^32-block logical ceiling cannot be
    /// mapped past it. And a directory holds no holes, so it cannot span more blocks than
    /// the image has; both bounds come from [`logical_block_count`](Self::logical_block_count).
    ///
    /// An inline regular file's length is its size field as it stands: its two regions hold
    /// the first of it and the rest reads as zeros.
    ///
    /// This is the length every read of an inode's data yields, so it is also the length
    /// anything declaring that data — a tar member's header — must state, or the
    /// declaration and the bytes disagree.
    pub(crate) fn file_len(&mut self, inode: &Inode) -> u64 {
        // An inline file's length is its size: what its two regions store, and zeros after
        // where the size runs past them. A region that does not read is a failure of the
        // read that asks for the bytes, which is where it is reported.
        if is_inline(inode) {
            return if is_regular(inode) {
                inode.size
            } else {
                self.inline_stored(inode).map_or(0, |c| c.len() as u64)
            };
        }
        if !maps_data(inode) {
            return 0;
        }
        let mapped =
            (self.logical_block_count(inode) as u64).saturating_mul(self.block_size as u64);
        inode.size.min(mapped)
    }

    /// The most names the source has room to describe: every name a well-formed
    /// filesystem holds occupies a directory record of at least [`MIN_DIRENT_LEN`] bytes
    /// in a block of its own filesystem, so the source's length divided by that is a
    /// bound no well-formed image reaches and a crafted one cannot exceed.
    fn max_names(&mut self) -> usize {
        usize::try_from(self.source_len() / MIN_DIRENT_LEN).unwrap_or(usize::MAX)
    }

    /// What recovering the journal applied when the filesystem was opened, or `None` when
    /// it was clean or its journal was not replayed.
    ///
    /// A filesystem carrying `needs_recovery` has its journal replayed into memory as it is
    /// opened, and every read after returns the blocks recovery would leave. Under a lenient
    /// policy, a journal that cannot be replayed leaves the blocks as their homes hold them,
    /// and [`scan`](Self::scan) reports why. Under [`JournalRecovery::AsOnDisk`] the journal
    /// is not replayed.
    #[must_use]
    pub fn journal_replay(&self) -> Option<&JournalReplay> {
        match self.journal.as_deref().map(|j| &j.outcome) {
            Some(Outcome::Replayed { report, .. }) => Some(report),
            None | Some(Outcome::NotReplayed(_) | Outcome::AsOnDisk) => None,
        }
    }

    /// The copy of its superblock the filesystem was opened by, where [`OpenOptions::superblock`]
    /// named one, and `None` where it was opened by its first.
    #[must_use]
    pub fn superblock_copy(&self) -> Option<SuperblockCopy> {
        self.by_copy.as_deref().map(|by| by.copy)
    }

    /// Whether the filesystem was left needing recovery: its superblock on disk carries
    /// `needs_recovery`, so its journal holds committed transactions that have not reached
    /// their homes. Of a filesystem opened by a copy of its superblock, whether its journal holds
    /// any, since a copy does not record it. [`journal_replay`](Self::journal_replay) says what became of them.
    #[must_use]
    pub fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }

    /// The superblock's state word (`s_state`) as it sits on disk: [`STATE_CLEAN`] where the
    /// last driver to have the filesystem unmounted it cleanly, and [`STATE_ERRORS`] where it
    /// found errors.
    ///
    /// It is the word on disk rather than in a superblock a replay put in its place, because
    /// it records what happened before any recovery. A filesystem with a journal keeps the
    /// clean bit set while it is mounted and records an unclean shutdown as
    /// [`needs_recovery`](Self::needs_recovery) instead.
    #[must_use]
    pub fn state_on_disk(&self) -> u16 {
        self.state_on_disk
    }

    /// What the superblock on disk records of how the last driver to have the filesystem put
    /// it down, as the findings a [`scan`](Self::scan) reports: [`ReadError::NotCleanlyUnmounted`]
    /// for either way a kernel records an unclean shutdown, and [`ReadError::ErrorsDetected`]
    /// where it found errors.
    ///
    /// A journal the read leaves unreplayed is reported as [`ReadError::NeedsRecovery`] in
    /// place of the first, by the scan, so the one shutdown is reported once.
    fn left_state(&self) -> Vec<ReadError> {
        let mut out = Vec::new();
        let as_on_disk = self
            .journal
            .as_deref()
            .is_some_and(|j| matches!(j.outcome, Outcome::AsOnDisk));
        // A copy's state is that of when it was written, and says nothing of the last driver.
        let state = match self.by_copy {
            None => self.state_on_disk,
            Some(_) => STATE_CLEAN,
        };
        if !as_on_disk && (self.needs_recovery || state & STATE_CLEAN == 0) {
            out.push(ReadError::NotCleanlyUnmounted);
        }
        if state & STATE_ERRORS != 0 {
            out.push(ReadError::ErrorsDetected);
        }
        out
    }

    /// The bytes of block `block`, as the reader presents it: with a replayed journal's copy
    /// in place of the home contents where recovery rewrites the block.
    ///
    /// # Errors
    ///
    /// [`ReadError::OutOfRange`] if the filesystem has no such block or the source ends
    /// before it; [`ReadError::Io`] if the source cannot be read.
    pub fn read_block(&mut self, block: u64) -> Result<Vec<u8>, ReadError> {
        self.block(block)
    }

    /// Parse the jbd2 journal superblock, or `None` when the image carries no journal.
    ///
    /// The journal lives in inode 8 (`s_journal_inum`); its first data block is the
    /// journal superblock. This parses the record's header: its magic, its version, and the
    /// fields [`JournalSuperblock`](crate::journal::JournalSuperblock) carries, among them
    /// the log start, which is 0 for an empty log. A [`scan`](Self::scan) holds the record to
    /// its checksum and its geometry.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if the journal inode or its first block cannot be read,
    /// or the block is not a valid journal superblock.
    pub fn journal_superblock(
        &mut self,
    ) -> Result<Option<crate::journal::JournalSuperblock>, ReadError> {
        let Some(first) = self.journal_superblock_block()? else {
            return Ok(None);
        };
        let block = self.block(first)?;
        Ok(Some(crate::journal::JournalSuperblock::read_from(&block)?))
    }

    /// The block holding the journal superblock, or `None` when the image carries no
    /// journal.
    ///
    /// Separate from [`journal_superblock`](Self::journal_superblock) because a caller
    /// writing the log's recorded identity back needs where it is, not only what it says.
    pub(crate) fn journal_superblock_block(&mut self) -> Result<Option<u64>, ReadError> {
        if !self.feature.has_journal() || self.sb.journal_inum == 0 {
            return Ok(None);
        }
        let inode = self.inode(self.sb.journal_inum)?;
        // On ext3 the journal is block-mapped, so this must not assume an extent tree.
        // Only the log's first block is wanted, so only that much of the map is built: an
        // inode whose size claims terabytes of journal costs one entry to read, not one
        // per block it claims.
        let want = self.logical_block_count(&inode).min(1);
        let first = self
            .journal_window(&inode, 0, want)?
            .first()
            .copied()
            .filter(|&b| b != 0)
            .ok_or(ReadError::BadJournal)?;
        Ok(Some(first))
    }

    /// [`map_window`](Self::map_window), for the journal file `inode`.
    fn journal_window(
        &mut self,
        inode: &Inode,
        first: usize,
        count: usize,
    ) -> Result<Vec<u64>, ReadError> {
        let mut doubts = Vec::new();
        let map = self.map_window(inode, first, count, &mut doubts);
        self.hold_doubts(
            "the map of the journal's blocks",
            &doubts,
            Category::Journal,
            inode.number,
        )?;
        map
    }

    /// Read a symlink's target, whether stored inline (fast) or in a data block (slow).
    ///
    /// A target longer than `PATH_MAX` is refused rather than read: no path this or any other
    /// kernel resolves is longer.
    ///
    /// The target ends at the first NUL after it, which is where the inode's size says it
    /// does. Where the two disagree a strict read refuses the link, and a lenient one answers
    /// the bytes up to the NUL.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] if the target's declared length is past `PATH_MAX`;
    /// [`ReadError::BadLinkTarget`] if the target is empty, and under a strict policy if it
    /// does not end where the inode's size says; [`ReadError`] variants if a slow symlink's
    /// block cannot be read.
    pub fn read_symlink(&mut self, inode: &Inode) -> Result<Vec<u8>, ReadError> {
        self.refuse_ciphertext(inode)?;
        let (target, fault) = self.stored_target(inode)?;
        match fault {
            Some(fault) if target.is_empty() => return Err(fault),
            Some(fault) => self.pass(fault)?,
            None => {}
        }
        Ok(target)
    }

    /// The target symbolic link `inode` stores, up to the NUL that ends it, and what is wrong
    /// with it where something is.
    fn stored_target(&mut self, inode: &Inode) -> Result<(Vec<u8>, Option<ReadError>), ReadError> {
        // The size is the image's own claim, so it is held to the longest path before it
        // decides what is read.
        let too_long = |size| ReadError::FileTooLarge {
            size,
            limit: MAX_PATH as u64,
        };
        if inode.size > MAX_PATH as u64 {
            return Err(too_long(inode.size));
        }
        // Everything the link keeps its target in: its two inline regions, its block area, or
        // its one block, which reads as zeros where the link maps none.
        let mut target = if is_inline(inode) {
            let mut regions = inode.block.to_vec();
            regions.extend(inline_extension(inode)?);
            regions
        } else if target_in_block_area(inode) {
            inode.block.to_vec()
        } else {
            let mut doubts = Vec::new();
            let map = self.map_window(inode, 0, 1, &mut doubts);
            self.hold_doubts(
                "the map of the link's block",
                &doubts,
                Category::Data,
                inode.number,
            )?;
            match map?.first() {
                Some(&phys) if phys != 0 => {
                    let block = self.block(phys)?;
                    // The target and the NUL that ends it.
                    let len = block.iter().take_while(|&&byte| byte != 0).count() + 1;
                    let met = self.listed_in_block(phys, 0, len.min(block.len()) as u64);
                    let location = Location {
                        block: Some(phys),
                        ..Location::at_inode(inode.number)
                    };
                    self.hold_record("the link's target", &met, Category::Data, location)?;
                    block
                }
                _ => Vec::new(),
            }
        };
        // A target kept inline fills its regions to the end, with nothing after it.
        let end = target.iter().position(|&byte| byte == 0);
        let ended = end.is_some() || is_inline(inode);
        target.truncate(end.unwrap_or(target.len()));
        if target.len() > MAX_PATH {
            return Err(too_long(target.len() as u64));
        }
        let held = target.len() as u64;
        let fault = if held == 0 {
            Some("is empty")
        } else if held < inode.size {
            Some("ends before the size the link records")
        } else if held > inode.size || !ended {
            Some("goes on past the size the link records")
        } else {
            None
        };
        Ok((
            target,
            fault.map(|fault| ReadError::BadLinkTarget {
                inode: inode.number,
                fault,
            }),
        ))
    }

    /// Read an inode's extended attributes, both the inline set stored in the inode
    /// and the set in its external attribute block, if any.
    ///
    /// # Errors
    ///
    /// [`ReadError`] variants if the attribute block or an entry cannot be read.
    pub fn xattrs(&mut self, inode: &Inode) -> Result<Vec<Xattr>, ReadError> {
        let number = inode.number;
        if let Some(fault) = self.extra_size_fault(inode) {
            self.pass_at(fault, number)?;
        }
        // Each region gives the entries that read. One that does not is refused where the
        // policy is fatal at it, and otherwise kept as a deviation and left out, with the rest.
        let mut stored = Vec::new();
        for region in [
            Ok(crate::ondisk::inline_entries(&inode.inline_xattr)),
            self.attribute_block(inode).map(|block| {
                block
                    .map(|block| crate::ondisk::block_entries(&block))
                    .unwrap_or_default()
            }),
        ] {
            match region {
                Ok(region) => {
                    stored.extend(region.entries);
                    if let Some(fault) = region.fault {
                        self.pass_at(ReadError::Parse(fault), number)?;
                    }
                }
                Err(e) => self.read_on_past_attribute(e, number)?,
            }
        }
        // The format's own entries are not attributes of the file, and a value kept in an
        // inode of its own is read from there. A value inode two entries name is read once.
        let mut out = Vec::new();
        let mut values_read: HashMap<u32, Vec<u8>> = HashMap::new();
        for entry in stored {
            if entry.is_the_formats() {
                continue;
            }
            let value = match entry.value {
                XattrValue::Here(value) => value,
                XattrValue::InInode { inode, size } => {
                    let value = match values_read.get(&inode) {
                        // The length is the entry's own claim, so a second entry naming the
                        // same inode is held to it as the first was.
                        Some(value) if value.len() != size as usize => {
                            Err(ReadError::BadValueInode {
                                inode,
                                fault: "it holds another length than the attribute declares",
                            })
                        }
                        Some(value) => Ok(value.clone()),
                        None => {
                            let value = self.value_in_inode(inode, size);
                            // What the read took from listed bytes is the attribute's, and no
                            // part of a file's content.
                            let from = self.passed.content_from().cloned();
                            self.passed.begin_content();
                            self.hold_listed("an attribute's value", from.iter(), |err| Anomaly {
                                category: Category::Xattr,
                                ..anomaly_at_inode(err, number)
                            })?;
                            value.inspect(|value| {
                                values_read.insert(inode, value.clone());
                            })
                        }
                    };
                    match value {
                        Ok(value) => value,
                        Err(e) => {
                            self.read_on_past_attribute(e, number)?;
                            continue;
                        }
                    }
                }
            };
            // An ACL leaves in the form every boundary speaks, which is the same widening the
            // inode's own times get: what is stored is this format's packing of a value, and
            // what a read reports is the value.
            let value = if entry.name == Acl::ACCESS_NAME || entry.name == Acl::DEFAULT_NAME {
                match crate::ondisk::decode_acl(&value) {
                    Ok(acl) => acl.encode(),
                    Err(source) => {
                        let fault = ReadError::MalformedAcl {
                            name: entry.name.clone(),
                            source,
                        };
                        self.read_on_past_attribute(fault, number)?;
                        continue;
                    }
                }
            } else {
                value
            };
            out.push(Xattr {
                name: entry.name,
                value,
            });
        }
        Ok(out)
    }

    /// Go on past an attribute of inode `ino` that does not read, leaving it out, where the
    /// policy reads on past `err`, which is kept as the attribute's. A source that failed is
    /// not the attribute's fault and stops the read whatever the policy.
    fn read_on_past_attribute(&mut self, err: ReadError, ino: u32) -> Result<(), ReadError> {
        if err.is_source() {
            return Err(err);
        }
        self.pass_as(anomaly_in_mapping(&err, ino, Category::Xattr), err)
    }

    /// The external attribute block of `inode`, where it has one, held to its checksum as it
    /// is read.
    fn attribute_block(&mut self, inode: &Inode) -> Result<Option<Vec<u8>>, ReadError> {
        if inode.file_acl == 0 {
            return Ok(None);
        }
        // The read bounds the pointer by the filesystem's own block count, so a pointer past
        // the filesystem but inside a larger disk image cannot read whatever sits beyond the
        // partition back as this inode's attributes.
        let block = self.block(inode.file_acl)?;
        let met = self.listed_in_block(inode.file_acl, 0, block.len() as u64);
        let location = Location {
            block: Some(inode.file_acl),
            ..Location::at_inode(inode.number)
        };
        self.hold_record("the attribute block", &met, Category::Xattr, location)?;
        if !self.whole_pass
            && self.feature.has_metadata_csum()
            && let Some(fault) = self.xattr_block_fault(inode.file_acl, &block)
        {
            self.pass_at(fault, inode.number)?;
        }
        Ok(Some(block))
    }

    /// Every entry of `inode`'s two attribute regions, in-inode first, as stored.
    fn stored_xattrs(&mut self, inode: &Inode) -> Result<Vec<StoredXattr>, ReadError> {
        let mut stored = parse_inline_stored(&inode.inline_xattr)?;
        if let Some(block) = self.attribute_block(inode)? {
            stored.extend(parse_block_stored(&block)?);
        }
        Ok(stored)
    }

    /// Where inode `inode` declares an extra area no inode has: one past its own end, or of a
    /// length that is no whole number of words.
    ///
    /// The attributes an inode holds in its body begin where that area ends, so one declared
    /// wrongly is an inode whose attributes are looked for where they are not. The pinned
    /// `e2fsck` takes any multiple of four up to the room the inode has (observed).
    fn extra_size_fault(&self, inode: &Inode) -> Option<ReadError> {
        let room = usize::from(self.sb.inode_size) - GOOD_OLD_INODE_SIZE;
        let sound = inode.extra_isize.is_multiple_of(4) && usize::from(inode.extra_isize) <= room;
        (!sound).then_some(ReadError::Parse(ParseError::InvalidField {
            structure: "Inode",
            field: "i_extra_isize",
            value: u64::from(inode.extra_isize),
        }))
    }

    /// The inode `number` an attribute keeps its `size`-byte value in, held to being one
    /// without reading its data.
    ///
    /// Four things are asked of it, each before anything is read:
    ///
    /// - The filesystem has `ea_inode`, the feature that defines a value kept in an inode.
    ///   Without it the entry's inode field has no meaning and names nothing.
    /// - The value is at most [`MAX_XATTR_VALUE`] bytes, the length `xattr(7)` documents
    ///   for a Linux attribute value. This is what bounds a read of one, since the length is
    ///   the entry's own claim and a sparse inode holds any length for nothing.
    /// - The inode is one the filesystem has, and carries [`InodeFlags::EA_INODE`], so an
    ///   entry naming any other inode reads none of that inode's bytes back as a value.
    /// - Its size is the length the entry declares. Observed on every value a Linux 7.1
    ///   driver kept in an inode: the inode's size is the value's length.
    ///
    /// Each failure is [`ReadError::BadValueInode`], an inode the filesystem lacks included,
    /// so a scan reporting this error reports every way an entry's inode is not its value's.
    /// A source that fails to read stays [`ReadError::Io`].
    fn value_inode(&mut self, number: u32, size: u32) -> Result<Inode, ReadError> {
        let bad = |fault| ReadError::BadValueInode {
            inode: number,
            fault,
        };
        if self.feature.incompat.bits() & INCOMPAT_EA_INODE == 0 {
            return Err(bad(
                "the filesystem does not have ea_inode, which keeps a value in an inode",
            ));
        }
        if size > MAX_XATTR_VALUE {
            return Err(bad(
                "the attribute declares a value longer than the 65536 bytes one may hold",
            ));
        }
        let held = match self.inode(number) {
            Ok(held) => held,
            Err(
                e @ (ReadError::Io { .. }
                | ReadError::ChecksumMismatch { .. }
                | ReadError::BadRange(_)),
            ) => return Err(e),
            Err(_) => return Err(bad("it is not an inode the filesystem has")),
        };
        if !held.flags.contains(InodeFlags::EA_INODE) {
            return Err(bad(
                "it does not carry the flag of an inode holding a value",
            ));
        }
        if held.size != u64::from(size) {
            return Err(bad("it holds another length than the attribute declares"));
        }
        Ok(held)
    }

    /// The value an attribute keeps in inode `number`, `size` bytes of it: the inode
    /// [`value_inode`](Self::value_inode) accepts, read whole.
    ///
    /// A read of the inode's data that fails for any reason but the source's is
    /// [`ReadError::BadValueInode`] too: the inode was named as holding a value, and what
    /// it holds does not read as one. The read is held to [`Limits::max_file_bytes`], as
    /// any whole-file read is.
    fn value_in_inode(&mut self, number: u32, size: u32) -> Result<Vec<u8>, ReadError> {
        let held = self.value_inode(number, size)?;
        match self.read_data(&held) {
            Ok(value) => Ok(value),
            Err(
                e @ (ReadError::Io { .. }
                | ReadError::ChecksumMismatch { .. }
                | ReadError::BadRange(_)),
            ) => Err(e),
            Err(_) => Err(ReadError::BadValueInode {
                inode: number,
                fault: "its data does not read",
            }),
        }
    }

    /// The bytes an inline inode stores: its 60-byte block area followed by its `system.data`
    /// attribute's value, which carries what the area has no room for, cut to the inode's
    /// size where the size is the shorter.
    ///
    /// Documented: the content begins in the block area and continues in `system.data`, which
    /// every inline inode carries, empty or not. Observed (Linux 7.1, 256-byte inodes): a file
    /// of up to 60 bytes keeps an empty `system.data`, and one of 100 keeps the 40 past the
    /// area.
    ///
    /// A regular file's size may be past what the two hold, and the bytes between read as
    /// zeros, as a hole does. Observed: the pinned `mke2fs -d` writes a source file that is
    /// all zeros, of any length tried up to 100 GiB at a 4 KiB block, as an inline inode
    /// recording the whole length over sixty zero bytes and an empty `system.data`, and the
    /// pinned `e2fsck` passes it up to the largest file a block map reaches
    /// ([`largest_file`](Self::largest_file)). [`read_into`](Self::read_into) and [`read_data_to`](Self::read_data_to)
    /// supply those zeros without holding them.
    fn inline_stored(&self, inode: &Inode) -> Result<Vec<u8>, ReadError> {
        let mut content = inode.block.to_vec();
        content.extend(inline_extension(inode)?);
        content.truncate(usize::try_from(inode.size).unwrap_or(usize::MAX));
        Ok(content)
    }

    /// Decode a device node's `(major, minor)` numbers from its block area. Only
    /// meaningful for a character- or block-special inode.
    #[must_use]
    pub fn device(&self, inode: &Inode) -> (u32, u32) {
        let b0 = u32::from_le_bytes([
            inode.block[0],
            inode.block[1],
            inode.block[2],
            inode.block[3],
        ]);
        let b1 = u32::from_le_bytes([
            inode.block[4],
            inode.block[5],
            inode.block[6],
            inode.block[7],
        ]);
        decode_device(b0, b1)
    }

    /// Read a directory's entries, skipping the unused slots and the checksum tail.
    ///
    /// Every entry handed back names an inode the filesystem has. An entry naming one it
    /// does not is refused where the entry is *read* rather than where a later resolution of
    /// it fails, so a caller listing a directory and a caller walking the tree get the same
    /// account of the same corruption. Whether the inode is *in use* is a separate question,
    /// which the bitmaps answer and a [`scan`](Self::scan) asks.
    ///
    /// What "refused" means is the policy's, and it is the same answer a name no directory
    /// could hold gets: a strict read stops at [`ReadError::DirEntryNoSuchInode`], and a
    /// lenient one leaves the entry out, keeps the fault in
    /// [`passed_deviations`](crate::FsTree::passed_deviations), and lets the scan report it. Two structurally
    /// equivalent faults in one record are not given opposite treatments, and a lenient read
    /// keeps the good entries beside the bad one — which is what it exists for.
    ///
    /// A record that does not frame ends the block it is in, since nothing says where the next
    /// one begins. A strict read refuses the directory there, as it does for a block the image
    /// does not hold. A lenient one goes on to the directory's next block and keeps the fault,
    /// which says that files may be missing.
    ///
    /// The directory itself is held to its size being the blocks it maps
    /// ([`ReadError::SizeDisagreesWithMap`]) and to opening with its `.` and `..` and holding
    /// neither elsewhere ([`ReadError::BadDotEntry`]). Which inode each of the two names is held
    /// by a walk, which knows the directory's number and its parent's as an [`Inode`] does not.
    ///
    /// This is one of the reads [`Limits::max_walk_entries`] governs: a directory is a
    /// structure read whole, so the cap on how many entries one read gathers applies here
    /// and not only across a tree. Past it the answer is
    /// [`ReadError::WalkTooLarge`] rather than a short listing.
    ///
    /// A block the mapping names more than once is read once. Nothing in the format stops a
    /// mapping pointing every one of its slots at a single block, and a directory of eight
    /// gibibytes' apparent length can do it from ten kilobytes of real content — so without
    /// this the entries of one block are yielded a million times over. A scan judges such a
    /// mapping once per block, and a read reads it once per block.
    ///
    /// # Errors
    ///
    /// [`ReadError::DirEntryNoSuchInode`] under a strict policy if an entry names an inode
    /// past the filesystem's inode count; [`ReadError::WalkTooLarge`] if the directory holds
    /// more
    /// entries than the bounds allow; [`ReadError::InodeNotADirectory`] if `inode` is not a
    /// directory; [`ReadError`] variants if the directory's blocks cannot be read or parsed.
    pub fn read_dir(&mut self, inode: &Inode) -> Result<Vec<Entry>, ReadError> {
        let mut map = self.listed_map(inode)?;
        self.hold_map(&mut map, inode, None)?;
        self.gather_entries(inode, map, Whose::default(), None)
    }

    /// Every entry of directory `inode`, whose map is `map`, held to the bounds
    /// [`read_dir`](Self::read_dir) states.
    fn gather_entries(
        &mut self,
        inode: &Inode,
        map: DirectoryMap,
        whose: Whose,
        path: Option<&[u8]>,
    ) -> Result<Vec<Entry>, ReadError> {
        let cap = self.limits.max_walk_entries.min(self.max_names());
        let mut entries = Vec::new();
        self.for_each_dir_entry(inode, map, whose, path, |entry| {
            if entries.len() >= cap {
                return Err(ReadError::WalkTooLarge { limit: cap });
            }
            entries.push(entry);
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(entries)
    }

    /// The map of directory `inode`, once it is one whose names can be listed.
    fn listed_map(&mut self, inode: &Inode) -> Result<DirectoryMap, ReadError> {
        // Asked here, where every listing passes: a directory's length is held to the
        // blocks the image has, and a regular file's is not, so a file read as a directory
        // would have its size decide how large a map is built.
        if !is_dir(inode) {
            return Err(ReadError::InodeNotADirectory);
        }
        self.refuse_ciphertext(inode)?;
        Ok(self.directory_map(inode))
    }

    /// Refuse a directory whose size and map disagree or whose map does not read, where the
    /// policy refuses it. A source that failed under the map is refused whatever the policy:
    /// it says nothing of the directory, and what it would have said is missing. `path` is the
    /// one the directory was reached by, where it was.
    fn hold_map(
        &mut self,
        map: &mut DirectoryMap,
        inode: &Inode,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        self.hold_dir_map(map, inode, path)?;
        match map.fault.take() {
            Some(fault) if fault.is_source() => Err(fault),
            // Every block the map names is listed, those past the size among them.
            Some(fault @ ReadError::SizeDisagreesWithMap { .. }) => self.pass(fault),
            Some(fault) => self.pass_names(
                fault,
                Records {
                    number: inode.number,
                    path,
                    block: None,
                },
            ),
            None => Ok(()),
        }
    }

    /// Hold what placed the blocks of directory `inode`, whose map is `map`, to the listed
    /// ranges.
    fn hold_dir_map(
        &mut self,
        map: &DirectoryMap,
        inode: &Inode,
        path: Option<&[u8]>,
    ) -> Result<(), ReadError> {
        let records = Records {
            number: inode.number,
            path,
            block: None,
        };
        let met = map.doubts.iter().map(|doubt| &doubt.range);
        self.hold_listed("the map of the directory's blocks", met, |err| {
            names_missing(err, records)
        })
    }

    /// Walk every live entry of a directory, calling `visit` until it answers `Break`.
    ///
    /// The one place directory bytes become names and references: `read_dir` collects
    /// through it, and a path resolution stops through it — so resolving a component reads
    /// a large directory only as far as the name it is after, rather than materializing
    /// every entry to use one.
    ///
    /// `map` is the directory's, from [`listed_map`](Self::listed_map), and `whose` what is
    /// known of which directory it is. `path` is the one it was reached by, where it was.
    fn for_each_dir_entry<F>(
        &mut self,
        inode: &Inode,
        map: DirectoryMap,
        whose: Whose,
        path: Option<&[u8]>,
        mut visit: F,
    ) -> Result<(), ReadError>
    where
        F: FnMut(Entry) -> Result<std::ops::ControlFlow<()>, ReadError>,
    {
        let at = |block| Records {
            number: inode.number,
            path,
            block,
        };
        if is_inline(inode) {
            if let Some(fault) = inline_parent_fault(inode, whose) {
                self.pass(fault)?;
            }
            let (regions, fault) = inline_dir_regions(inode);
            if let Some(fault) = fault {
                self.pass_names(fault, at(None))?;
            }
            for region in regions {
                if self
                    .read_entries(&region, Place::Later, at(None), &mut visit)?
                    .is_break()
                {
                    return Ok(());
                }
            }
            return Ok(());
        }
        let mut seen_blocks = HashSet::new();
        // Each block is held to its checksum as it is read, in the role the index gives it.
        let seal = self.seal_of(inode);
        let (root_indexed, interior) = match seal {
            Some(_) => {
                self.directory_index_layout(&map.blocks, inode.flags.contains(InodeFlags::INDEX))?
            }
            None => (false, HashSet::new()),
        };
        // The blocks past the size hold entries as the ones it covers do, so a read that goes
        // on past a size that is wrong lists them.
        for (logical, phys) in (0..).zip(map.blocks.into_iter().chain(map.past)) {
            // A directory block a mapping does not name holds no entries, and one it names
            // twice holds them once.
            if phys == 0 || !seen_blocks.insert(phys) {
                continue;
            }
            let block = match self.block(phys) {
                Ok(block) => block,
                Err(e) if e.is_source() => return Err(e),
                Err(e) => {
                    self.pass_names(e, at(Some(phys)))?;
                    continue;
                }
            };
            self.hold_dir_records(at(Some(phys)), &block)?;
            let count_offset = index_count_offset(logical, root_indexed, &interior);
            self.hold_dir_block(seal, phys, &block, count_offset)?;
            if self
                .read_entries(
                    &block,
                    Place::of_block(logical, whose),
                    at(Some(phys)),
                    &mut visit,
                )?
                .is_break()
            {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Walk the live entries of one directory block, calling `visit` until it answers `Break`,
    /// and say whether it did.
    ///
    /// The one parser a directory's records go through, for a read and for a scan alike: what
    /// differs between them is what a record's fault does, which `on_fault` decides. A read's
    /// refuses where its policy is fatal and skips the record otherwise; a scan's records a
    /// finding and goes on. A record that does not frame ends the block either way, since
    /// nothing after it is framed. `scanned`, where given, is what a scan knows of the
    /// inodes: a reference into a group whose inodes are not initialized is a fault, and so
    /// is one to an inode the bitmaps mark free. `place` is where the records sit, which the
    /// dot entries among them are held to.
    fn for_each_entry_in_block<F>(
        &self,
        block: &[u8],
        place: Place,
        names: Names,
        scanned: Option<ScannedInodes<'_>>,
        on_fault: &mut dyn FnMut(RecordFault, ReadError) -> Result<(), ReadError>,
        visit: &mut F,
    ) -> Result<std::ops::ControlFlow<()>, ReadError>
    where
        F: FnMut(Entry) -> Result<std::ops::ControlFlow<()>, ReadError>,
    {
        let typed = self.feature.has_filetype();
        let mut off = 0;
        // Walk to the end of the block. Under `metadata_csum` the final twelve
        // bytes are a checksum tail, which parses as a zero-inode slot and is
        // skipped by the `inode != 0` test below; without the feature the kernel
        // tiles real entries across the whole block, so a legitimate entry can begin
        // in those last twelve bytes. Stopping short of the block's end would drop
        // it.
        for index in 0.. {
            if off >= block.len() {
                break;
            }
            let (entry, rec_len) = match DirEntry::read_from(&block[off..], block.len()) {
                Ok(parsed) => parsed,
                Err(e) => {
                    on_fault(RecordFault::Framing, ReadError::Parse(e))?;
                    break;
                }
            };
            // [`DirEntry::read_from`] returns no record shorter than the eight-byte
            // header it parses, so `off` always advances and this cannot fire. It
            // guards that invariant rather than describing a record an image holds: a
            // zero-length one would turn the walk below into the one thing a reader of
            // hostile bytes must never do.
            if rec_len == 0 {
                on_fault(RecordFault::Framing, ReadError::BadDirectory)?;
                break;
            }
            if let Some(fault) = place.fault(index, entry.inode, &entry.name) {
                on_fault(RecordFault::Dot, fault)?;
            } else if index < 2
                && matches!(place, Place::First(_))
                && typed
                && !matches!(entry.file_type, FileType::Dir | FileType::Unknown)
            {
                // Each of the two names a directory, whatever is known of which one.
                let (inode, recorded) = (entry.inode, entry.file_type.to_u8());
                on_fault(
                    RecordFault::Type,
                    ReadError::DirEntryType { inode, recorded },
                )?;
            }
            if entry.inode != 0 {
                // An entry naming an inode the filesystem does not have and an entry
                // carrying a name no directory could hold are the same fault in two
                // fields, and get the same treatment: a read whose policy refuses
                // deviations refuses them, and one that does not leaves the entry out and
                // lets the scan report it. Failing the whole listing instead discards the
                // good entries beside the bad one — which is precisely what a lenient read
                // exists to recover.
                //
                // Both checks sit here because this is where bytes become a name and a
                // reference: one check covers listing, resolution, the walk, the scan, and
                // every sink a walk feeds, and no later caller has to remember either.
                let fault = if names == Names::Plain && is_hostile_entry(&entry.name) {
                    Some((
                        RecordFault::Name,
                        ReadError::HostileName { inode: entry.inode },
                    ))
                } else if let Err(e) = self.check_dir_entry_inode(entry.inode) {
                    Some((RecordFault::Reference, e))
                } else if scanned.is_some_and(|scanned| {
                    scanned
                        .uninit_groups
                        .contains(&((entry.inode - 1) / self.sb.inodes_per_group.max(1)))
                }) {
                    Some((
                        RecordFault::Reference,
                        ReadError::InodeInUninitGroup { inode: entry.inode },
                    ))
                } else if scanned.is_some_and(|scanned| scanned.in_use.marks_free(entry.inode)) {
                    Some((
                        RecordFault::Reference,
                        ReadError::DirEntryUnusedInode { inode: entry.inode },
                    ))
                } else {
                    None
                };
                if let Some((kind, e)) = fault {
                    on_fault(kind, e)?;
                    off += rec_len;
                    continue;
                }
                // A byte that is no type at all leaves the entry's own name and reference as
                // they are, so the entry is kept.
                let recorded = block[off + 7];
                if typed && recorded != 0 && entry.file_type == FileType::Unknown {
                    let inode = entry.inode;
                    on_fault(
                        RecordFault::Type,
                        ReadError::DirEntryType { inode, recorded },
                    )?;
                }
                let keep = visit(Entry {
                    name: entry.name,
                    inode: entry.inode,
                    file_type: entry.file_type,
                })?;
                if keep.is_break() {
                    return Ok(keep);
                }
            }
            off += rec_len;
        }
        Ok(std::ops::ControlFlow::Continue(()))
    }

    /// Whether the shared frame shows the node inode `number` is, or a read goes on past it: a
    /// name leading to no kind of file, or to a link whose target does not read, names nothing
    /// a tree can be written out as. What a lenient read goes on past is kept under the inode,
    /// and under `path` where the read knows it, since nothing is handed out to name it.
    ///
    /// A strict read refuses the first here, and the second where the target is read, so it is
    /// shown a link whatever its target. A source that failed is not the link's fault, and an
    /// encrypted target is what it should be: each is the error of whatever reads the target.
    fn shows(
        &mut self,
        number: u32,
        inode: &Inode,
        path: Option<&[u8]>,
    ) -> Result<bool, ReadError> {
        let fault = if !names_a_file_type(inode.mode) {
            ReadError::BadInodeType {
                inode: number,
                file_type: inode.mode & 0o170000,
            }
        } else if self.policy == ReadPolicy::Lenient && is_symlink(inode) {
            match self.read_symlink(inode) {
                Ok(_) | Err(ReadError::Encrypted { .. }) => return Ok(true),
                Err(e) if e.is_source() => return Err(e),
                Err(e) => e,
            }
        } else {
            return Ok(true);
        };
        self.pass_named(fault, number, path)?;
        Ok(false)
    }

    /// Hold `err`, which leaves names of the directory `records` are in unread, to the
    /// policy: refused where it is fatal, and otherwise kept under the directory, saying what it
    /// costs.
    fn pass_names(&mut self, err: ReadError, records: Records<'_>) -> Result<(), ReadError> {
        self.pass_as(names_missing(&err, records), err)
    }

    /// Walk the records of one run as a read does: [`for_each_entry_in_block`](
    /// Self::for_each_entry_in_block) with each fault refused where the policy is fatal at it,
    /// and otherwise kept as the read goes on past it, with a record whose name or reference is
    /// the fault left out.
    ///
    /// A record that does not frame ends the run, since nothing says where the next one begins,
    /// and what is kept of it says where `records` are: the names past it are read nowhere else.
    fn read_entries<F>(
        &mut self,
        block: &[u8],
        place: Place,
        records: Records<'_>,
        visit: &mut F,
    ) -> Result<std::ops::ControlFlow<()>, ReadError>
    where
        F: FnMut(Entry) -> Result<std::ops::ControlFlow<()>, ReadError>,
    {
        let policy = self.policy;
        let mut passed = Vec::new();
        let walked = self.for_each_entry_in_block(
            block,
            place,
            Names::Plain,
            None,
            &mut |kind, e| {
                if policy.is_fatal(e.anomaly().severity) {
                    return Err(e);
                }
                passed.push((kind, e));
                Ok(())
            },
            visit,
        );
        for (kind, fault) in passed {
            match kind {
                RecordFault::Framing => self.pass_names(fault, records)?,
                _ => self.note(&fault),
            }
        }
        walked
    }

    /// The hash index of `dir`, or `None` where it has none this reader can follow: no index
    /// flag, a filesystem without `dir_index`, a root that does not parse, an algorithm this
    /// crate does not compute, a superblock recording neither way a name's bytes hash, or a
    /// depth past what the format allows without `largedir`. `blocks` is `dir`'s map.
    fn dir_index(&mut self, dir: &Inode, blocks: &[u64]) -> Result<Option<DirIndex>, ReadError> {
        use crate::hash::HashVersion;

        if !dir.flags.contains(InodeFlags::INDEX) || !self.feature.has_dir_index() {
            return Ok(None);
        }
        let Some(root) = self.dir_block_at(blocks, 0)? else {
            return Ok(None);
        };
        // An index in listed bytes is not followed: the leaves hold every name whatever it says.
        if !self
            .listed_in_block(blocks[0], 0, root.len() as u64)
            .is_empty()
        {
            return Ok(None);
        }
        let seal = self.seal_of(dir);
        self.hold_dir_block(seal, blocks[0], &root, Some(DX_ROOT_COUNT_OFFSET))?;
        let Ok((code, levels)) = read_dx_root_info(&root) else {
            return Ok(None);
        };
        // The root records the algorithm, and the codes past the three algorithms are the same
        // three read as unsigned; for the three themselves, the superblock says how bytes read.
        // Where it records neither way, which hash a name with a high byte has is unknown, so
        // the index is one this reader does not follow and the directory is read entry by
        // entry.
        let (version, signedness) = match code {
            0..=2 => match HashSignedness::from_flags(self.sb.flags) {
                Some(signedness) => (code, signedness),
                None => return Ok(None),
            },
            3..=5 => (code - 3, HashSignedness::Unsigned),
            _ => return Ok(None),
        };
        let Some(version) = HashVersion::from_u8(version) else {
            return Ok(None);
        };
        if levels > self.deepest_index() {
            return Ok(None);
        }
        Ok(Some(DirIndex {
            blocks: blocks.to_vec(),
            root,
            levels,
            version,
            signedness,
            seal,
        }))
    }

    /// Descend `index` from its root: at each level to the last entry whose hash is at or below
    /// `major`, or to the first entry where `major` is `None`. Answers the entries of each level
    /// and the one followed, or `None` where a level is not an index node.
    fn descend(
        &mut self,
        index: &DirIndex,
        major: Option<u32>,
    ) -> Result<Option<IndexPath>, ReadError> {
        let mut path: IndexPath = Vec::with_capacity(usize::from(index.levels) + 1);
        let mut block = index.root.clone();
        let mut count_offset = DX_ROOT_COUNT_OFFSET;
        for level in 0..=index.levels {
            let Ok(entries) = read_dx_entries(&block, count_offset) else {
                return Ok(None);
            };
            // The first entry stores no hash and covers everything below the second's.
            let at = major.map_or(0, |major| {
                entries[1..].partition_point(|entry| entry.hash <= major)
            });
            let child = entries[at].block;
            path.push((entries, at));
            if level < index.levels {
                let Some(node) = self.index_block(index, child, Some(DX_NODE_COUNT_OFFSET))? else {
                    return Ok(None);
                };
                block = node;
                count_offset = DX_NODE_COUNT_OFFSET;
            }
        }
        Ok(Some(path))
    }

    /// Find `name` in the directory `dir`, inode `number`, through its hash index.
    ///
    /// The lookup the format documents. The name is hashed with the algorithm the index root
    /// records and the filesystem's seed; the descent takes, at each level, the last entry
    /// whose hash is at or below the name's; and the leaf that names is read. Where it does
    /// not hold the name, the leaves that follow in tree order are read for as long as the
    /// entry leading to each carries the same hash with its low bit set, which is how a run of
    /// names sharing one hash continues across a split.
    ///
    /// A name whose hash this crate moves off the end of the hash space is also followed into
    /// the leaf its unmoved hash leads to, which is where a writer that leaves the hash where
    /// it fell places the name ([`crate::hash`]).
    ///
    /// An index this cannot follow answers [`Indexed::Unusable`], and the caller reads every
    /// block of the directory instead. The leaves hold every name whatever the index says, so
    /// the answer is the same and only its cost differs. Whether the index leads to every name
    /// it holds is the scan's question.
    fn find_indexed(
        &mut self,
        number: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<Indexed, ReadError> {
        use crate::hash::{dir_hash, unmoved_major};

        self.refuse_ciphertext(dir)?;
        // A case-folded directory's index is hashed over its names folded, which this reader
        // does not compute; its blocks hold every name, as stored, and are read instead.
        if dir.flags.contains(InodeFlags::CASEFOLD) {
            return Ok(Indexed::Unusable);
        }
        if !dir.flags.contains(InodeFlags::INDEX) {
            return Ok(Indexed::Unusable);
        }
        // A directory whose size and map disagree is one this reads the whole of, where a
        // policy lets it be read at all: the index may lead into blocks the size leaves out.
        let mut map = self.directory_map(dir);
        if map.fault.is_some() || !map.doubts.is_empty() {
            self.hold_map(&mut map, dir, None)?;
            return Ok(Indexed::Unusable);
        }
        let Some(index) = self.dir_index(dir, &map.blocks)? else {
            return Ok(Indexed::Unusable);
        };
        // The root opens with the directory's dot entries, as the first block of any directory
        // does, so a lookup through an index holds them as one through the entries does.
        let whose = Whose {
            own: Some(number),
            parent: None,
        };
        let held = |logical: u32| Records {
            number: dir.number,
            path: None,
            block: map.blocks.get(logical as usize).copied(),
        };
        let _ = self.read_entries(&index.root, Place::First(whose), held(0), &mut |_| {
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        let hash = dir_hash(name, index.version, index.signedness, &self.sb.hash_seed);
        let unmoved = unmoved_major(hash.major);
        let Some(mut path) = self.descend(&index, Some(hash.major))? else {
            return Ok(Indexed::Unusable);
        };

        // Every leaf is visited at most once, since tree order only moves forward; the bound
        // is the directory's own length.
        for _ in 0..index.blocks.len() {
            let (entries, at) = path.last().expect("the descent pushed one level at least");
            let Some(leaf) = self.index_block(&index, entries[*at].block, None)? else {
                return Ok(Indexed::Unusable);
            };
            let mut found = (0, FileType::Unknown);
            self.hold_dir_records(held(entries[*at].block), &leaf)?;
            let place = Place::of_block(u64::from(entries[*at].block), whose);
            let hit = self.read_entries(
                &leaf,
                place,
                held(entries[*at].block),
                &mut |entry: Entry| {
                    Ok(if entry.name == name {
                        found = (entry.inode, entry.file_type);
                        std::ops::ControlFlow::Break(())
                    } else {
                        std::ops::ControlFlow::Continue(())
                    })
                },
            )?;
            if hit.is_break() {
                return Ok(Indexed::Found(found.0, found.1));
            }
            let next = match self.next_leaf(&index, &mut path)? {
                Step::Leaf(next) => next,
                Step::End => return Ok(Indexed::Absent),
                Step::Unusable => return Ok(Indexed::Unusable),
            };
            let continues = next == hash.major | DX_HASH_CONTINUED
                || unmoved.is_some_and(|unmoved| next & !DX_HASH_CONTINUED == unmoved);
            if !continues {
                return Ok(Indexed::Absent);
            }
        }
        Ok(Indexed::Unusable)
    }

    /// Hold every name in an indexed directory to the leaf its index leads it to, and report
    /// the first that sits elsewhere: a lookup through the index would not find it. A block
    /// holding names that the index leads to none of is reported the same way.
    ///
    /// A leaf holds the hashes from the one its entry records up to the next leaf's, and also
    /// that next hash where the next leaf's entry marks it continued. A name this crate moves
    /// off the end of the hash space fits where either of its two hashes does.
    ///
    /// A leaf in `judged` has been held to the same range already, by this directory or
    /// another, and is not hashed again. Its finding, where it had one, was reported then.
    /// A sound filesystem gives every leaf one directory, so this changes nothing there; on
    /// an image whose directories share their blocks, it is what keeps the hashing to the
    /// leaves the image holds rather than the leaves its directories claim.
    fn scan_index(
        &mut self,
        ino: u32,
        dir: &Inode,
        map: &DirectoryMap,
        judged: &mut HashSet<JudgedLeaf>,
        out: &mut Findings<Anomaly>,
    ) {
        use crate::hash::{dir_hash, unmoved_major};

        // A case-folded directory's names are hashed folded, which this reader does not
        // compute, so where each belongs is not a question it can ask of one. Its entries are
        // still held to their framing and references.
        if dir.flags.contains(InodeFlags::CASEFOLD) {
            return;
        }
        if !dir.flags.contains(InodeFlags::INDEX) || !self.feature.has_dir_index() {
            return;
        }
        // The shape of the index, and then what it leads to, which is asked of one whose shape
        // holds. A block of it that does not read is the record scan's to name.
        if let Ok(Some(fault)) = self.index_fault(&map.blocks) {
            out.push(anomaly_at_inode(
                &ReadError::BadDirectoryIndex { fault },
                ino,
            ));
            return;
        }
        let Ok(Some(index)) = self.dir_index(dir, &map.blocks) else {
            return;
        };
        let Ok(Some(mut path)) = self.descend(&index, None) else {
            return;
        };
        // Each leaf in tree order with the hash its range begins at.
        let mut leaves: Vec<(u32, u32)> = Vec::new();
        let mut low = 0u32;
        for _ in 0..index.blocks.len() {
            let (entries, at) = path.last().expect("the descent pushed one level at least");
            leaves.push((entries[*at].block, low));
            match self.next_leaf(&index, &mut path) {
                Ok(Step::Leaf(next)) => low = next,
                Ok(Step::End) => break,
                Ok(Step::Unusable) | Err(_) => return,
            }
        }
        let names = Names::of(dir);
        // A block the index leads to none of holds no name a lookup finds. The index's own
        // nodes are such blocks and hold no entry: the root's two are the directory's own,
        // and an interior node is one record naming no inode. Any other holding an entry is
        // named, once for the directory.
        let reached: HashSet<u32> = leaves.iter().map(|&(leaf, _)| leaf).collect();
        for logical in 1..index.blocks.len() as u32 {
            if reached.contains(&logical) {
                continue;
            }
            let Ok(Some(block)) = self.dir_block_at(&index.blocks, logical) else {
                continue;
            };
            let mut held = None;
            let _ = self.for_each_entry_in_block(
                &block,
                Place::Later,
                names,
                None,
                &mut |_, _| Ok(()),
                &mut |entry: Entry| {
                    held = Some(entry.inode);
                    Ok(std::ops::ControlFlow::Break(()))
                },
            );
            if let Some(inode) = held {
                out.push(anomaly_at_inode(&ReadError::IndexOmitsBlock { inode }, ino));
                break;
            }
        }
        let fits = |major: u32, low: u32, high: Option<u32>| {
            low & !DX_HASH_CONTINUED <= major
                && high.is_none_or(|high| {
                    major < high & !DX_HASH_CONTINUED || major | DX_HASH_CONTINUED == high
                })
        };
        for (k, &(leaf, low)) in leaves.iter().enumerate() {
            let high = leaves.get(k + 1).map(|&(_, next)| next);
            let Some(&phys) = index.blocks.get(leaf as usize) else {
                continue;
            };
            if !judged.insert((phys, low, high, index.version, index.signedness, names)) {
                continue;
            }
            let Ok(Some(block)) = self.dir_block_at(&index.blocks, leaf) else {
                continue;
            };
            let mut misplaced = None;
            // The records' own faults are the record scan's to name; this asks only where
            // each name sits, and stops where the records do.
            let mut on_fault = |kind, e| match kind {
                RecordFault::Framing => Err(e),
                _ => Ok(()),
            };
            let walked = self.for_each_entry_in_block(
                &block,
                Place::Later,
                names,
                None,
                &mut on_fault,
                &mut |entry: Entry| {
                    let major = dir_hash(
                        &entry.name,
                        index.version,
                        index.signedness,
                        &self.sb.hash_seed,
                    )
                    .major;
                    let placed = fits(major, low, high)
                        || unmoved_major(major).is_some_and(|unmoved| fits(unmoved, low, high));
                    Ok(if placed {
                        std::ops::ControlFlow::Continue(())
                    } else {
                        misplaced = Some(entry.inode);
                        std::ops::ControlFlow::Break(())
                    })
                },
            );
            if walked.is_ok()
                && let Some(inode) = misplaced
            {
                out.push(anomaly_at_inode(
                    &ReadError::IndexMisplacesName { inode },
                    ino,
                ));
                return;
            }
        }
    }

    /// What is wrong with the shape of the index over `blocks`, a directory's map, where
    /// something is: its root's header, each node's, and how the nodes name their blocks.
    ///
    /// Each rule is one the pinned `e2fsck` holds an index to (observed): the root's reserved
    /// word is zero, its header eight bytes long, its flags none that change what it means, its
    /// hash one of the three, and its depth within what the filesystem allows; and every node
    /// has room for exactly the entries its block holds, fills no more of it than there is, and
    /// names its blocks in hash order, each once in the whole index.
    fn index_fault(&mut self, blocks: &[u64]) -> Result<Option<&'static str>, ReadError> {
        let Some(root) = self.dir_block_at(blocks, 0)? else {
            return Ok(None);
        };
        // Past the two dot entries: the reserved word, the hash, the header's own length, the
        // depth and the flags (documented, the ext4 Hash Tree Directories table of the root).
        let [hash, length, levels, flags] = [28, 29, 30, 31].map(|at| root[at]);
        if get_u32(&root, 24) != 0 || length != 8 {
            return Ok(Some("has a root whose header is not one"));
        }
        if flags & 1 != 0 {
            return Ok(Some("has a root with a flag this reader does not know"));
        }
        if crate::hash::HashVersion::from_u8(hash).is_none() {
            return Ok(Some("names a hash the format does not put there"));
        }
        if levels > self.deepest_index() {
            return Ok(Some("is deeper than the filesystem allows"));
        }
        let checksums = self.feature.has_metadata_csum();
        let mut named = HashSet::from([0u32]);
        let mut level = vec![root];
        for depth in 0..=levels {
            let count_offset = if depth == 0 {
                DX_ROOT_COUNT_OFFSET
            } else {
                DX_NODE_COUNT_OFFSET
            };
            let mut below = Vec::new();
            for node in &level {
                let limit = usize::from(get_u16(node, count_offset));
                let Ok(entries) = read_dx_entries(node, count_offset) else {
                    return Ok(Some("has a node whose entry count is not one"));
                };
                if limit != dx_limit(self.block_size, count_offset, checksums)
                    || entries.len() > limit
                {
                    return Ok(Some("has a node whose room is not its block's"));
                }
                if !entries.is_sorted_by_key(|entry| entry.hash) {
                    return Ok(Some("has a node out of hash order"));
                }
                for entry in &entries {
                    if !named.insert(entry.block) {
                        return Ok(Some("names one block twice"));
                    }
                    let held = blocks.get(entry.block as usize).is_some_and(|&b| b != 0);
                    if !held {
                        return Ok(Some("names a block the directory does not have"));
                    }
                    if depth < levels {
                        below.extend(self.dir_block_at(blocks, entry.block)?);
                    }
                }
            }
            level = below;
        }
        Ok(None)
    }

    /// The most levels below its root an index of this filesystem has: two with `large_dir`,
    /// and one without. Observed: `e2fsck` accepts the index of two levels the Linux kernel
    /// builds under `large_dir`, and calls its root invalid once the feature is cleared.
    fn deepest_index(&self) -> u8 {
        if self.feature.incompat.bits() & INCOMPAT_LARGEDIR != 0 {
            DX_MAX_INDIRECT_LEVELS + 1
        } else {
            DX_MAX_INDIRECT_LEVELS
        }
    }

    /// Move `path` to the next leaf in tree order: the next entry at the deepest level that
    /// has one, and the first entry of every level below it. Answers the hash of the entry it
    /// moved to, which is the hash the next leaf's range begins at.
    fn next_leaf(&mut self, index: &DirIndex, path: &mut IndexPath) -> Result<Step, ReadError> {
        let Some(level) = path
            .iter()
            .rposition(|(entries, at)| at + 1 < entries.len())
        else {
            return Ok(Step::End);
        };
        path[level].1 += 1;
        let hash = path[level].0[path[level].1].hash;
        for below in level + 1..path.len() {
            let (entries, at) = &path[below - 1];
            let Some(node) =
                self.index_block(index, entries[*at].block, Some(DX_NODE_COUNT_OFFSET))?
            else {
                return Ok(Step::Unusable);
            };
            let Ok(entries) = read_dx_entries(&node, DX_NODE_COUNT_OFFSET) else {
                return Ok(Step::Unusable);
            };
            path[below] = (entries, 0);
        }
        Ok(Step::Leaf(hash))
    }

    /// The block at logical block `logical` of the directory `index` is over, held to its
    /// checksum as the role `count_offset` names: where an index node keeps its entry count,
    /// or `None` for a leaf of entries. `None` where the directory's map has no block there, and
    /// where an index node is in listed bytes.
    fn index_block(
        &mut self,
        index: &DirIndex,
        logical: u32,
        count_offset: Option<usize>,
    ) -> Result<Option<Vec<u8>>, ReadError> {
        let Some(block) = self.dir_block_at(&index.blocks, logical)? else {
            return Ok(None);
        };
        let phys = index.blocks[logical as usize];
        let listed = |reader: &Self| reader.listed_in_block(phys, 0, block.len() as u64);
        if count_offset.is_some() && !listed(self).is_empty() {
            return Ok(None);
        }
        self.hold_dir_block(index.seal, phys, &block, count_offset)?;
        Ok(Some(block))
    }

    /// The directory block at logical block `logical`, or `None` where the directory's map
    /// has no block there. Block zero is the root, and is asked for only as the root.
    fn dir_block_at(&mut self, blocks: &[u64], logical: u32) -> Result<Option<Vec<u8>>, ReadError> {
        match blocks
            .get(logical as usize)
            .copied()
            .filter(|&phys| phys != 0)
        {
            Some(phys) => Ok(Some(self.block(phys)?)),
            None => Ok(None),
        }
    }

    /// Resolve a path to its inode number and inode, following symbolic links.
    ///
    /// The path is resolved against *this filesystem's* root, never the host's — an
    /// absolute link target restarts at inode 2 of this image, and nothing here can name
    /// a file outside it. A leading `/` is optional, `.` and empty components are
    /// skipped, and `..` ascends to the directory the resolution descended from, staying
    /// at the root where there is nothing to ascend to.
    ///
    /// Symbolic links in the path are followed, including in the final component.
    /// This is not a nicety on a Linux root filesystem: a merged-`/usr` distribution
    /// makes `/lib`, `/bin`, and `/sbin` links into `/usr`, so `/lib/modules` — the
    /// first place to look when a kernel boots without drivers — is unreachable without
    /// following one.
    ///
    /// Resolution follows at most [`MAX_SYMLINK_HOPS`](crate::MAX_SYMLINK_HOPS) links, so a cycle terminates.
    ///
    /// Each directory is read only as far as the name it resolves — through its hash index
    /// where it has one — and nothing is gathered, so [`Limits::max_walk_entries`] does not
    /// govern a lookup, and an entry past the name is not read. A lenient lookup that an index
    /// answers with no name reads every entry of the directory, so it finds what
    /// [`read_dir`](Self::read_dir) lists whatever is wrong with the index.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] if a component names no entry;
    /// [`ReadError::NotADirectory`] if a non-final component is not a directory;
    /// [`ReadError::SymlinkLoop`] if the path follows too many links;
    /// [`ReadError`] variants if a directory or link along the way cannot be read.
    pub fn lookup(&mut self, path: &[u8]) -> Result<(u32, Inode), ReadError> {
        self.resolve(path, true)
    }

    /// Resolve a path to its inode number and inode, following symbolic links in every
    /// component *except* the last — so a path naming a symlink yields the link itself,
    /// not its target. Otherwise as [`lookup`](Self::lookup).
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup).
    pub fn lookup_no_follow(&mut self, path: &[u8]) -> Result<(u32, Inode), ReadError> {
        self.resolve(path, false)
    }

    /// Walk `path` component by component from the root, expanding symbolic links.
    ///
    /// `follow_final` decides whether a link in the last component is expanded; the
    /// links before it always are, because a path cannot continue through a link
    /// without going where it points.
    fn resolve(&mut self, path: &[u8], follow_final: bool) -> Result<(u32, Inode), ReadError> {
        crate::resolve::drive(self, path, follow_final)
    }

    /// Walk the whole tree, yielding one [`WalkEntry`] per name below the root.
    ///
    /// Entries come out in depth-first order, each directory's names sorted. The walk
    /// starts *below* the root: the root directory itself has no name and so no entry,
    /// and every path begins with `/`. `.` and `..` are not yielded.
    ///
    /// A directory inode is descended into only the first time it is reached, so a
    /// directory cycle or a hard-linked directory bounds the walk rather than fanning
    /// it out; the repeat still appears as an entry, it is simply not descended.
    ///
    /// # Bounds
    ///
    /// The walk is bounded by [`Limits::max_walk_entries`] and by the number of names the
    /// source has room to hold, whichever is smaller. Reaching either is an error rather
    /// than a short list: a walk that returned what it managed to gather would drop names
    /// with nothing to say it had, and a caller extracting a tree would write an
    /// incomplete one and see success.
    ///
    /// The bound counts every name the walk has *found*, not only the ones it has yielded.
    /// Each name reached may reveal a whole directory's worth more, so a bound on what is
    /// yielded alone would leave what is held bounded by the product of the two.
    ///
    /// The structural bound is what makes this safe to point at an image built to be
    /// hostile: distinct directory inodes may map the *same* data blocks, so a small image
    /// can describe an unbounded number of names, while a well-formed one spends at least
    /// [`MIN_DIRENT_LEN`] bytes of its own blocks per name and so can never reach the
    /// bound.
    ///
    /// # Errors
    ///
    /// [`ReadError::RootNotADirectory`] if the root inode is not a directory,
    /// [`ReadError::BadInodeType`] under [`ReadPolicy::Strict`] if a name leads to an inode
    /// that is no kind of file, [`ReadError`] variants if any directory along the walk
    /// cannot be read,
    /// [`ReadError::RepeatedDirectory`] under [`ReadPolicy::Strict`] if an entry names a
    /// directory the tree already reaches, or [`ReadError::WalkTooLarge`] if the tree holds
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
    /// The order, the bounds, and the cycle handling are [`walk`](Self::walk)'s exactly;
    /// what differs is what the walk holds. `walk` accumulates every name, so it costs one
    /// whole [`Inode`] and path per name in the tree, all of them live at once. This holds
    /// only the *frontier* — the names reached and not yet visited — and holds each of those
    /// as a path and an inode number rather than as an inode, reading the inode back when
    /// the name comes up. That is what makes a whole tree processable without its size
    /// setting the working set: writing an archive, counting a tree, building an index.
    ///
    /// It is a frontier and not a fixed set. Depth-first over an explicit stack, the
    /// frontier is every unvisited sibling along the path currently being walked, so a
    /// directory holding a million names does put a million paths on it — bounded, but not
    /// small. What it is *not* is the whole tree, and it costs no inode per pending name.
    ///
    /// The names on the frontier count against the walk's bounds exactly as the names
    /// already visited do, which is what keeps the bound a bound on an image built to be
    /// hostile: without it, one bound's worth of visits could each discover a whole
    /// directory's worth of names, and the frontier would be the product rather than the
    /// sum.
    ///
    /// `visit` receives the reader itself, so it may read each entry's contents,
    /// attributes, or link target as it goes. It is called once per name, in walk order,
    /// and an error it returns stops the walk and is returned unchanged — so a consumer's
    /// own failure is not reported as a fault in the image.
    ///
    /// The error type is the consumer's, and the walk's own [`ReadError`]s convert into it,
    /// so a caller whose work has failures of its own — writing an archive, say — reports
    /// them in its own vocabulary rather than forcing them through this one.
    ///
    /// # Errors
    ///
    /// Whatever `visit` returns, or the [`walk`](Self::walk) errors converted into it:
    /// [`ReadError::RootNotADirectory`] if the root inode is not a directory,
    /// [`ReadError::BadInodeType`] under a strict policy if a name leads to an inode that is
    /// no kind of file, [`ReadError`] variants if a directory cannot be read, or
    /// [`ReadError::WalkTooLarge`] if the tree holds more names than the bounds allow.
    pub fn walk_with<E: From<ReadError>>(
        &mut self,
        mut visit: impl FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    ) -> Result<(), E> {
        self.walk_within(None, &mut visit)
    }

    /// [`walk_with`](Self::walk_with), over the names whose paths `part` takes in.
    fn walk_within<E: From<ReadError>>(
        &mut self,
        part: Option<&TreePart>,
        mut visit: impl FnMut(&mut Self, WalkEntry) -> Result<(), E>,
    ) -> Result<(), E> {
        crate::walk::drive(self, part, |reader, placed: Placed| {
            visit(reader, placed.entry)
        })
    }
}

/// The ext family's half of the shared resolution: a directory listing to find a name in, and
/// an inode number to come back to a directory by.
impl<R: Read + Seek> crate::resolve::Resolve for Reader<R> {
    /// An inode number, not an inode: the descent holds one per component, and an [`Inode`]
    /// carries its inline attribute region — the same reason the walk's frontier holds a
    /// number. The inode is read again on the way back up, which happens once per `..`.
    type Ancestor = u32;

    /// The number and the inode both, which is what a lookup hands back: a caller that has
    /// resolved a path has the inode it named without reading it a second time.
    type Node = (u32, Inode);

    type Error = ReadError;

    fn root_node(&mut self) -> Result<Self::Node, ReadError> {
        let root = self.root_inode(None)?;
        // A root that is not a directory is a filesystem with no tree, which is a fault in
        // it and not a path that names nothing.
        if !is_dir(&root) {
            return Err(ReadError::RootNotADirectory {
                file_type: root.mode & 0o170000,
            });
        }
        Ok((ROOT_INO, root))
    }

    fn ancestor_of(&self, node: &Self::Node) -> u32 {
        node.0
    }

    fn node_at(&mut self, ancestor: u32) -> Result<Self::Node, ReadError> {
        Ok((ancestor, self.inode(ancestor)?))
    }

    fn is_directory(&self, node: &Self::Node) -> bool {
        is_dir(&node.1)
    }

    fn find_name(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Self::Node>, ReadError> {
        // An index that leads nowhere is the image's word that the name is absent, and a lenient
        // read takes it from the entries themselves: a damaged index leads past names that a
        // listing gives.
        let lenient = self.policy == ReadPolicy::Lenient;
        let found = match self.find_indexed(dir.0, &dir.1, name) {
            Ok(Indexed::Found(ino, recorded)) => Some((ino, recorded)),
            Ok(Indexed::Absent) if !lenient => None,
            Ok(Indexed::Absent | Indexed::Unusable) => self.find_listed(dir, name)?,
            Err(e) if lenient && !e.is_source() => self.find_listed(dir, name)?,
            Err(e) => return Err(e),
        };
        let Some((ino, recorded)) = found else {
            return Ok(None);
        };
        // The inode is held to what its entry says of it as a walk holds it.
        let inode = self.inode(ino)?;
        self.hold_entry(ino, recorded, &inode, None)?;
        Ok(Some((ino, inode)))
    }

    fn read_link(&mut self, node: &Self::Node, path: &[u8]) -> Result<Option<Vec<u8>>, ReadError> {
        if !is_symlink(&node.1) {
            return Ok(None);
        }
        // A target longer than a path can be is refused before it is read, so a crafted
        // `i_size` cannot make one link allocate the whole image.
        if node.1.size > MAX_PATH as u64 {
            return Err(self.not_found(path));
        }
        Ok(Some(self.read_symlink(&node.1)?))
    }

    fn not_found(&self, path: &[u8]) -> ReadError {
        ReadError::NotFound {
            path: path.to_vec(),
        }
    }

    fn not_a_directory(&self, _node: &Self::Node, path: &[u8]) -> ReadError {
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

impl<R: Read + Seek> Reader<R> {
    /// The inode the entry `name` of directory `dir` names, and the type the entry records,
    /// found by reading the directory's entries in order until it is met.
    fn find_listed(
        &mut self,
        dir: &(u32, Inode),
        name: &[u8],
    ) -> Result<Option<(u32, FileType)>, ReadError> {
        // Streamed with an early stop rather than listed and searched: a resolution asks
        // for one name, and a large directory read whole per component would cost every
        // entry's allocation to use one of them.
        let mut found = None;
        let mut map = self.listed_map(&dir.1)?;
        self.hold_map(&mut map, &dir.1, None)?;
        let whose = Whose {
            own: Some(dir.0),
            parent: None,
        };
        self.for_each_dir_entry(&dir.1, map, whose, None, |e| {
            Ok(if e.name == name {
                found = Some((e.inode, e.file_type));
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            })
        })?;
        Ok(found)
    }
}

/// What the walk's frontier holds of a name it has reached and not visited.
#[derive(Clone, Copy)]
pub(crate) struct Pending {
    /// The inode the name leads to.
    number: u32,
    /// The directory holding the name.
    parent: u32,
    /// What the entry says the inode is.
    recorded: FileType,
}

/// A name the walk visits, beside the directory that holds it, which a directory's own `..`
/// is held to naming.
pub(crate) struct Placed {
    entry: WalkEntry,
    parent: u32,
}

/// The ext family's half of the shared walk: an inode number on the frontier, an inode
/// number as the cycle key, and a directory listing as the children.
impl<R: Read + Seek> crate::walk::Walk for Reader<R> {
    /// An inode number, not an inode: an [`Inode`] carries its inline attribute region,
    /// which is the inode size less 128 bytes, and holding one per pending name would make
    /// the frontier cost what the whole tree does. The inode is read at the pop instead,
    /// which is the same one read per name the listing would have done — moved, not added.
    type Keep = Pending;
    type Entry = Placed;
    type Key = u32;
    type Error = ReadError;

    fn cap(&mut self) -> usize {
        self.limits.max_walk_entries.min(self.max_names())
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, ReadError> {
        let root = self.root_inode(Some(b""))?;
        // The root is descended into like any other directory, so it is checked to be one
        // like any other — as every child below it is, and as each component `resolve`
        // walks through is.
        //
        // What an unguarded root costs is not a wrong listing. A directory's logical length
        // is bounded by the blocks it could materially hold; a regular file's is not, because
        // it may legitimately be sparse. So inode 2 with a regular-file mode and a large
        // `i_size` sends `read_dir` to build a block map at the full logical size before a
        // single entry exists to read — tens of gigabytes from an image of a few kilobytes,
        // reached by a plain `walk()` with no sink involved.
        if !is_dir(&root) {
            return Err(ReadError::RootNotADirectory {
                file_type: root.mode & 0o170000,
            });
        }
        self.walk_dir_blocks = 0;
        let children = self.walk_directory(ROOT_INO, ROOT_INO, &root, &Rc::from(&[][..]))?;
        Ok((children, vec![ROOT_INO]))
    }

    /// A name whose inode lies where the filesystem holds no inode leads nowhere: a strict walk
    /// refuses the tree for it, and a lenient one keeps the fault under its path and goes on.
    fn resolve(
        &mut self,
        pending: crate::walk::Unjoined<Pending>,
    ) -> Result<Option<Placed>, ReadError> {
        let (path, pending) = pending.into_joined();
        let Pending {
            number,
            parent,
            recorded,
        } = pending;
        let inode = match self.inode_reached(number, Some(&path)) {
            Ok(inode) => inode,
            Err(
                err @ (ReadError::NoSuchInode { .. } | ReadError::OutOfRange { what: "inode", .. }),
            ) => {
                self.pass_named(err, number, Some(&path))?;
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        // A name leading to an inode that is no kind of file is a tree with a hole where
        // the name is. A strict walk refuses it, and a lenient one hands the inode out as
        // it is recorded, for a caller that reads inodes, and keeps the fault under its path.
        self.hold_entry(number, recorded, &inode, Some(&path))?;
        self.hold_file_size(&inode)?;
        Ok(Some(Placed {
            entry: WalkEntry {
                path,
                number,
                inode,
            },
            parent,
        }))
    }

    fn descend_key(&self, placed: &Placed) -> Option<u32> {
        is_dir(&placed.entry.inode).then_some(placed.entry.number)
    }

    fn children(
        &mut self,
        placed: &Placed,
    ) -> Result<Vec<crate::walk::Unjoined<Pending>>, ReadError> {
        let WalkEntry {
            path,
            number,
            inode,
        } = &placed.entry;
        self.walk_directory(*number, placed.parent, inode, &Rc::from(path.as_slice()))
    }

    fn repeated(&mut self, placed: &Placed) -> Result<(), ReadError> {
        self.pass(ReadError::RepeatedDirectory {
            inode: placed.entry.number,
        })
    }

    fn repeated_name(&mut self, pending: &crate::walk::Unjoined<Pending>) -> Result<(), ReadError> {
        self.pass(ReadError::RepeatedName {
            inode: pending.keep().number,
        })
    }

    fn too_large(limit: usize) -> ReadError {
        ReadError::WalkTooLarge { limit }
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        Some(&mut self.passed)
    }
}

impl<R: Read + Seek> Reader<R> {
    /// The names below directory `number`, which `parent` names, for the walk in progress, with
    /// the directory's blocks counted against what the walk's directories may claim together.
    ///
    /// A walk reads every directory it reaches, so the sum of what they claim is what it
    /// costs. Past the blocks the image holds, the walk is refused under either policy, as it
    /// is past its cap on names: a walk that went on would cost directories times blocks, and
    /// one that stopped short would hand back a tree with names missing.
    fn walk_directory(
        &mut self,
        number: u32,
        parent: u32,
        inode: &Inode,
        prefix: &Rc<[u8]>,
    ) -> Result<Vec<crate::walk::Unjoined<Pending>>, ReadError> {
        let mut map = self.listed_map(inode)?;
        let mut spent = self.walk_dir_blocks;
        let within = self.spend_directory_blocks(&mut spent, map.claimed);
        self.walk_dir_blocks = spent;
        if !within {
            return Err(ReadError::DirectoryBlocksShared { inode: number });
        }
        self.hold_map(&mut map, inode, Some(prefix))?;
        self.walk_children(number, parent, inode, map, prefix)
    }

    /// The names below directory `inode`, number `number` and named by `parent`, each beside
    /// the directory's path with its inode number, in reverse name order so a stack pops them
    /// in name order. `.` and `..` are skipped.
    ///
    /// The inode itself is deliberately not read here: the walk reads it when the name comes
    /// off the stack, so a pending name costs its name and a few bytes rather than a whole
    /// [`Inode`].
    fn walk_children(
        &mut self,
        number: u32,
        parent: u32,
        inode: &Inode,
        map: DirectoryMap,
        prefix: &Rc<[u8]>,
    ) -> Result<Vec<crate::walk::Unjoined<Pending>>, ReadError> {
        let whose = Whose {
            own: Some(number),
            parent: Some(parent),
        };
        let mut entries = self.gather_entries(inode, map, whose, Some(prefix))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut children = Vec::new();
        for e in entries.into_iter().rev() {
            // The two entries a directory holds for itself and its parent are not names
            // below it, so no path is built from either. A name no directory could hold
            // needs no test here: `read_dir` above either refused it or left it out, so
            // one never reaches this loop.
            if crate::path::is_dot_entry(&e.name) {
                continue;
            }
            let pending = Pending {
                number: e.inode,
                parent: number,
                recorded: e.file_type,
            };
            let child = crate::walk::Unjoined::below(prefix, e.name, pending)
                .map_err(|_| ReadError::PathTooLong { limit: MAX_PATH })?;
            children.push(child);
        }
        Ok(children)
    }
}

impl<R: Read + Seek> Reader<R> {
    /// `entry`, which a walk reached, in the shared frame, or `None` where the read goes on past
    /// it: it is [no node a tree shows](Self::shows).
    fn shown(&mut self, entry: WalkEntry) -> Result<Option<TreeEntry<Inode>>, TreeError> {
        if !self.shows(entry.number, &entry.inode, Some(&entry.path))? {
            return Ok(None);
        }
        // A file's content is written after its entry, so a file whose content is ciphertext is
        // refused where the walk reaches it, before anything of it is written, as a directory
        // whose names are is.
        if is_regular(&entry.inode) {
            self.refuse_ciphertext(&entry.inode)?;
        }
        tree_entry(self, entry).map(Some)
    }
}

/// How a read failure classifies in the crate's family-agnostic frame.
///
/// The mapping is what the crate's shared surface can say about an ext failure: a source
/// that could not be read stays exactly what it was, a feature this reader does not follow
/// is unsupported, a bound being reached is a limit, and everything else is the image's own
/// bytes being wrong.
impl From<ReadError> for TreeError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Io { kind, message } => TreeError::source(Family::Ext, kind, message),
            ReadError::UnsupportedIncompat { .. }
            | ReadError::UnsupportedLayout { .. }
            | ReadError::Encrypted { .. } => TreeError::Unsupported {
                family: Family::Ext,
                detail: err.to_string(),
            },
            ReadError::FileTooLarge { .. } => TreeError::limit(Family::Ext, Bound::FileBytes, &err),
            ReadError::PathTooLong { .. } => TreeError::limit(Family::Ext, Bound::PathBytes, &err),
            ReadError::WalkTooLarge { .. } => TreeError::limit(Family::Ext, Bound::Entries, &err),
            ReadError::BadRange(_) => TreeError::BadRange {
                family: Family::Ext,
                detail: err.to_string(),
            },
            other => TreeError::Malformed {
                family: Family::Ext,
                detail: other.to_string(),
            },
        }
    }
}

/// The ext family's implementation of the crate's extraction surface.
///
/// The node handle is the [`Inode`] itself, which the walk already read, so a sink that
/// stats and then reads a file costs no second lookup of it.
/// A journal's log, reached through the file that holds it, one mapping window at a time.
struct JournalLog<'a, R> {
    reader: &'a mut Reader<R>,
    inode: Inode,
    /// The window of the journal file's map last looked up: its first log block and the
    /// blocks of the image it maps to.
    window: Option<(u32, Vec<u64>)>,
}

impl<R: Read + Seek> crate::replay::Log for JournalLog<'_, R> {
    fn locate(&mut self, n: u32) -> Result<u64, ReadError> {
        let width = MAP_WINDOW_BLOCKS as u32;
        let start = n - n % width;
        if self.window.as_ref().map(|(first, _)| *first) != Some(start) {
            let map = self
                .reader
                .journal_window(&self.inode, start as usize, MAP_WINDOW_BLOCKS)?;
            self.window = Some((start, map));
        }
        let at = self
            .window
            .as_ref()
            .and_then(|(_, map)| map.get((n - start) as usize).copied())
            .unwrap_or(0);
        if at == 0 {
            return Err(ReadError::JournalMalformed {
                log_block: n,
                detail: "a log block the journal file does not map",
            });
        }
        Ok(at)
    }

    fn read(&mut self, n: u32) -> Result<Vec<u8>, ReadError> {
        let at = self.locate(n)?;
        self.reader.block(at)
    }

    fn read_record(&mut self, n: u32) -> Result<Vec<u8>, ReadError> {
        let at = self.locate(n)?;
        let block = self.reader.block(at)?;
        self.reader.hold_log(at, block.len() as u64)?;
        Ok(block)
    }
}

impl<R: Read + Seek> FsTree for Reader<R> {
    type Node = Inode;

    fn family(&self) -> Family {
        Family::Ext
    }

    fn max_file_bytes(&self) -> u64 {
        self.limits.max_file_bytes
    }

    fn content_unit(&self) -> u64 {
        self.block_size as u64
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
        F: FnMut(&mut Self, TreeEntry<Inode>) -> Result<(), E>,
    {
        // The root has no name, so `walk_with` does not reach it. Yielding it first under
        // the empty path is what lets a sink apply the root's own metadata without a second
        // way of asking for it.
        //
        // It is classified the same way every other node is rather than assumed to be a
        // directory: the root of a sound filesystem is one, and an image that says
        // otherwise is what a sink has to be told about rather than shown a kind the bytes
        // do not carry.
        let root = self
            .root_inode(Some(b""))
            .map_err(|e| E::from(TreeError::from(e)))?;
        let root_entry = WalkEntry {
            path: Vec::new(),
            number: ROOT_INO,
            inode: root,
        };
        let root_entry = tree_entry(self, root_entry).map_err(E::from)?;
        visit(self, root_entry)?;

        // `walk_with` reports in the caller's error type and needs it to carry a
        // `ReadError`; the visitor here carries a `TreeError` instead. This holds both for
        // the length of the walk and unwraps them at the end, so a failure of the
        // filesystem and a failure of the sink each reach the caller as itself.
        let part = self.part.clone();
        self.walk_within::<WalkFail<E>>(part.as_ref(), |reader, entry| {
            match reader.shown(entry).map_err(WalkFail::Tree)? {
                Some(node) => visit(reader, node).map_err(WalkFail::Visitor),
                None => Ok(()),
            }
        })
        .map_err(WalkFail::into_caller)
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    fn stat(&mut self, node: &Inode, _synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        // ext4 records every property the shared frame names, so nothing is invented and
        // the synthesis inputs go unused. A caller's values are not applied over what the
        // image holds: what is stored is what is reported.
        let xattrs = self.xattrs(node)?;
        Ok(Attributes::read(self.metadata(node), xattrs))
    }

    fn read_bytes(
        &mut self,
        node: &Inode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        // A directory and a slow symlink map blocks too, holding entries and a target rather
        // than file contents, so the question asked of the node is its kind and not whether
        // it maps anything.
        if node.mode & 0o170000 != 0o100000 {
            return Ok(0);
        }
        Ok(Reader::read_into(self, node, offset, buf)?)
    }

    fn link_target(&mut self, node: &Inode) -> Result<Vec<u8>, TreeError> {
        if node.mode & 0o170000 != 0o120000 {
            return Err(TreeError::Malformed {
                family: Family::Ext,
                detail: "the node is not a symbolic link".to_string(),
            });
        }
        Ok(self.read_symlink(node)?)
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<Inode>, TreeError> {
        let (number, inode) = self.lookup(path).map_err(|e| not_found_or(path, e))?;
        let kind = node_kind(self, number, &inode)?;
        Ok(Child::new(crate::tree::last_name(path), kind, inode))
    }

    fn list(&mut self, dir: &Inode) -> Result<Vec<Child<Inode>>, TreeError> {
        if !is_dir(dir) {
            return Err(crate::tree::not_a_directory(Family::Ext));
        }
        let entries = self.read_dir(dir)?.into_iter().map(|e| (e.name, e.inode));
        let mut out = Vec::new();
        for (name, number) in crate::tree::listed(Family::Ext, self.policy, entries)? {
            let inode = self.inode(number)?;
            if !self.shows(number, &inode, None)? {
                continue;
            }
            let kind = node_kind(self, number, &inode)?;
            out.push(Child::new(name, kind, inode));
        }
        Ok(out)
    }

    fn child(&mut self, dir: &Inode, name: &[u8]) -> Result<Option<Child<Inode>>, TreeError> {
        if !is_dir(dir) {
            return Err(crate::tree::not_a_directory(Family::Ext));
        }
        let dir = (dir.number, dir.clone());
        let found = crate::resolve::Resolve::find_name(self, &dir, name)?;
        let Some((number, inode)) = found else {
            return Ok(None);
        };
        let kind = node_kind(self, number, &inode)?;
        Ok(Some(Child::new(name.to_vec(), kind, inode)))
    }

    /// In blocks: the filesystem's block count, and the free blocks its group descriptors
    /// count. On a mounted filesystem after a `sync`, the Linux kernel had the groups' counts on
    /// the disk as `statfs` gave them and the superblock's total still as it was before the
    /// writes (observed), so the groups' are the ones to add up.
    ///
    /// The unit is the block, or under `bigalloc` the cluster, which is what a group's free
    /// count counts there (observed: `dumpe2fs` reports sixteen free blocks for each free
    /// cluster the descriptors of a sixteen-block-cluster filesystem count).
    fn usage(&mut self) -> Result<Usage, TreeError> {
        let mut free = 0u64;
        for group in 0..self.group_count() {
            free += u64::from(self.group_descriptor(group)?.free_blocks_count);
        }
        let cluster = self.cluster_blocks();
        Ok(Usage::new(
            self.block_size as u64 * cluster,
            self.sb.blocks_count.div_ceil(cluster),
            free,
        ))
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

/// Project one walk entry into the shared frame: what the node is, and whether the image
/// says more than one name reaches it.
///
/// The type nibble of a mode names one of seven things, and an inode carrying any other
/// value is malformed — so it is refused here rather than resolved to whichever kind is
/// nearest. Guessing would be the shape of bug that turns an unreadable inode into a socket
/// a sink then goes and creates: a lenient open reaches this with whatever the image said,
/// so the nibble is the image's claim rather than a fact.
fn tree_entry<R: Read + Seek>(
    reader: &mut Reader<R>,
    entry: WalkEntry,
) -> Result<TreeEntry<Inode>, TreeError> {
    let WalkEntry {
        path,
        number,
        inode,
        ..
    } = entry;
    let kind = node_kind(reader, number, &inode)?;
    // A directory has more than one link by construction — its own name and its `.` — so
    // its link count says nothing, and it is never a second name for anything. Only an
    // inode the image says has more than one name carries an identity, which keeps a sink's
    // table down to the tree's hard links rather than a path per file in it.
    let shared = (!matches!(kind, NodeKind::Directory) && inode.links_count > 1)
        .then_some(u64::from(number));
    let mut entry = TreeEntry::new(path, kind, inode);
    entry.shared = shared;
    Ok(entry)
}

/// What inode `number` is, in the shared frame's words: the one projection a walk, a lookup
/// and a listing all go through.
fn node_kind<R: Read + Seek>(
    reader: &mut Reader<R>,
    number: u32,
    inode: &Inode,
) -> Result<NodeKind, TreeError> {
    Ok(match inode.mode & 0o170000 {
        0o040000 => NodeKind::Directory,
        0o100000 => NodeKind::File {
            size: reader.file_len(inode),
        },
        0o120000 => NodeKind::Symlink,
        0o020000 => {
            let (major, minor) = reader.device(inode);
            NodeKind::CharDevice { major, minor }
        }
        0o060000 => {
            let (major, minor) = reader.device(inode);
            NodeKind::BlockDevice { major, minor }
        }
        0o010000 => NodeKind::Fifo,
        0o140000 => NodeKind::Socket,
        other => {
            return Err(TreeError::Malformed {
                family: Family::Ext,
                detail: format!(
                    "inode {number} records file type {other:#o}, which names no file type"
                ),
            });
        }
    })
}

/// A lookup's failure in the shared frame: a path that names nothing is that, and everything
/// else is what any other read's failure is.
fn not_found_or(path: &[u8], err: ReadError) -> TreeError {
    match err {
        ReadError::NotFound { .. }
        | ReadError::NotADirectory { .. }
        | ReadError::SymlinkLoop { .. } => TreeError::not_found(Family::Ext, path),
        other => TreeError::from(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<R: Read + Seek> Reader<R> {
        /// The index of the directory `dir`, over its own map.
        fn index_of(&mut self, dir: &Inode) -> Result<Option<DirIndex>, ReadError> {
            let map = self.directory_map(dir);
            self.dir_index(dir, &map.blocks)
        }

        /// What the index of the directory `dir` answers for `name`. The directory's number is
        /// the one its own `.` names.
        fn find_in(&mut self, dir: &Inode, name: &[u8]) -> Result<Indexed, ReadError> {
            let map = self.directory_map(dir);
            let number = get_u32(&self.block(map.blocks[0])?, 0);
            self.find_indexed(number, dir, name)
        }
    }
    use crate::geometry::GrowReservation;
    use crate::materialize::{FormatOptions, format};
    use crate::source::{Metadata, TreeBuilder};
    use crate::time::Timestamp;

    const MIB: u64 = 1024 * 1024;

    fn opts() -> FormatOptions {
        let mut o = FormatOptions::new([1u8; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
        o.grow = GrowReservation::UpTo(32 * 1024 * MIB);
        o
    }

    #[test]
    fn an_io_failure_keeps_the_kind_it_was_classified_as() {
        // A truncated image and an unreadable one are different outcomes, and a caller
        // that only sees the message has to match on text to tell them apart. The kind
        // travels alongside so it does not have to.
        let truncated = ReadError::from(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "image ends mid-superblock",
        ));
        let ReadError::Io { kind, message } = &truncated else {
            panic!("expected an i/o error, got {truncated:?}");
        };
        assert_eq!(*kind, std::io::ErrorKind::UnexpectedEof);
        assert!(message.contains("image ends mid-superblock"), "{message}");
        // And the text a caller logs still carries the message, so the richer payload did
        // not come at the cost of the rendering.
        assert!(
            truncated.to_string().contains("image ends mid-superblock"),
            "{truncated}"
        );

        let denied = ReadError::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(matches!(
            denied,
            ReadError::Io {
                kind: std::io::ErrorKind::PermissionDenied,
                ..
            }
        ));
    }

    #[test]
    fn a_size_past_the_logical_ceiling_is_not_a_length_a_read_yields() {
        // A file's size field is the image's own claim; the length a read yields is what
        // the map reaches, and no map reaches past 2^32 logical blocks. Anything that
        // declares an inode's data ahead of streaming it — a tar member's header — states
        // the second, or it promises bytes the body will never carry.
        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new().file(
            b"/hello".to_vec(),
            b"hi\n".to_vec(),
            Metadata::new(0o644, time),
        );
        let image = format(source, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let (_, mut inode) = r.lookup(b"/hello").unwrap();
        assert_eq!(r.file_len(&inode), 3);

        // 16 TiB at a 4 KiB block is the whole logical reach of a map; past it the size
        // field is the only thing saying the bytes are there.
        let ceiling = MAX_LOGICAL_BLOCKS * r.block_size as u64;
        for claimed in [ceiling + 1, ceiling * 2, u64::MAX] {
            inode.size = claimed;
            assert_eq!(r.file_len(&inode), ceiling, "claimed {claimed}");
        }
        // Below the ceiling the two agree, so nothing an ordinary image holds is narrowed.
        inode.size = ceiling;
        assert_eq!(r.file_len(&inode), ceiling);
    }

    /// The walk as a path-to-inode map, for the tests that ask what is at a path rather
    /// than which paths share an inode.
    fn walk_tree<R: Read + Seek>(r: &mut Reader<R>) -> std::collections::BTreeMap<Vec<u8>, Inode> {
        r.walk()
            .unwrap()
            .into_iter()
            .map(|e| (e.path, e.inode))
            .collect()
    }

    #[test]
    fn reads_back_an_empty_filesystem() {
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        assert_eq!(r.superblock().inodes_count, 16384);
        // Root has only lost+found.
        let root = r.inode(2).unwrap();
        let entries = r.read_dir(&root).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.clone()).collect();
        assert!(names.contains(&b".".to_vec()));
        assert!(names.contains(&b"..".to_vec()));
        assert!(names.contains(&b"lost+found".to_vec()));
    }

    #[test]
    fn default_image_carries_a_readable_empty_journal() {
        // The default profile has a journal: inode 8 is a regular extent file, the
        // superblock points at it and backs up its block map, and its first block is a
        // well-formed, empty v2 jbd2 superblock. A 512 MiB image sizes to 4096 blocks.
        let image = format(TreeBuilder::new(), 512 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        assert!(r.feature().has_journal());
        assert_eq!(r.superblock().journal_inum, 8);
        assert_eq!(r.superblock().jnl_backup_type, 1);

        let jsb = r.journal_superblock().unwrap().expect("has a journal");
        assert_eq!(jsb.block_size, 4096);
        assert_eq!(jsb.max_len, 4096);
        assert_eq!(jsb.first, 1);
        assert_eq!(jsb.sequence, 1);
        assert_eq!(jsb.start, 0);
        assert_eq!(jsb.nr_users, 1);
        assert_eq!(jsb.uuid, [1u8; 16]);

        // The journal inode is a regular extent file of the journal's size, and the
        // superblock's s_jnl_blocks backup mirrors its i_block map.
        let inode = r.inode(8).unwrap();
        assert_eq!(inode.mode, 0o100600);
        assert_eq!(inode.links_count, 1);
        assert!(inode.flags.contains(InodeFlags::EXTENTS));
        assert_eq!(inode.size, 4096 * 4096);
        for (i, word) in inode.block.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(*word);
            assert_eq!(r.superblock().jnl_blocks[i], w, "jnl_blocks[{i}]");
        }
        assert_eq!(r.superblock().jnl_blocks[16], inode.size as u32);
    }

    #[test]
    fn no_journal_feature_leaves_inode_eight_empty() {
        // Clearing has_journal reverts inode 8 to an empty reserved inode with no
        // superblock journal pointer — the reader reports no journal. The orphan file's
        // entries are journalled, so it goes with the journal.
        let mut o = opts();
        o.feature.compat = crate::feature::Compat::from_bits(
            o.feature.compat.bits()
                & !(crate::feature::Compat::HAS_JOURNAL.bits()
                    | crate::feature::Compat::ORPHAN_FILE.bits()),
        );
        let image = format(TreeBuilder::new(), 64 * MIB, o).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        assert!(!r.feature().has_journal());
        assert_eq!(r.superblock().journal_inum, 0);
        assert_eq!(r.superblock().jnl_backup_type, 0);
        assert!(r.journal_superblock().unwrap().is_none());
        // Inode 8 is an empty reserved inode (it still carries a metadata checksum, so
        // compare the content fields rather than the whole struct).
        let inode = r.inode(8).unwrap();
        assert_eq!(inode.mode, 0);
        assert_eq!(inode.links_count, 0);
        assert_eq!(inode.size, 0);
        assert_eq!(inode.blocks, 0);
    }

    #[test]
    fn round_trips_a_populated_tree() {
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/etc".to_vec(), m(0o755))
            .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
            .symlink(
                b"/etc/mtab".to_vec(),
                b"/proc/self/mounts".to_vec(),
                m(0o777),
            )
            .file(
                b"/big".to_vec(),
                vec![0x42; 20_000],
                m(0o600).owned_by(7, 9),
            );
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let tree = walk_tree(&mut r);

        // File contents survive.
        let hostname = &tree[&b"/etc/hostname".to_vec()];
        assert_eq!(r.read_data(hostname).unwrap(), b"ferrosys\n");
        assert_eq!(hostname.mode, 0o100644);

        // A large file spanning several blocks reads back byte-for-byte.
        let big = &tree[&b"/big".to_vec()];
        assert_eq!(r.read_data(big).unwrap(), vec![0x42; 20_000]);
        assert_eq!(big.uid, 7);
        assert_eq!(big.gid, 9);

        // A fast symlink's target reads back.
        let mtab = &tree[&b"/etc/mtab".to_vec()];
        assert_eq!(r.read_symlink(mtab).unwrap(), b"/proc/self/mounts");
        assert_eq!(mtab.mode & 0o170000, 0o120000);
    }

    #[test]
    fn round_trips_hardlinks_as_a_shared_inode() {
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .file(b"/a".to_vec(), b"shared".to_vec(), m(0o644))
            .hardlink(b"/b".to_vec(), b"/a".to_vec(), m(0o644));
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let root = r.inode(2).unwrap();
        let entries = r.read_dir(&root).unwrap();
        let a = entries.iter().find(|e| e.name == b"a").unwrap().inode;
        let b = entries.iter().find(|e| e.name == b"b").unwrap().inode;
        assert_eq!(a, b, "hard links share one inode");
        assert_eq!(r.inode(a).unwrap().links_count, 2);
    }

    #[test]
    fn round_trips_a_slow_symlink() {
        let time = Timestamp::from_secs(1_700_000_000);
        let target = vec![b'p'; 200];
        let src = TreeBuilder::new().symlink(
            b"/link".to_vec(),
            target.clone(),
            Metadata::new(0o777, time),
        );
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let root = r.inode(2).unwrap();
        let link_ino = r
            .read_dir(&root)
            .unwrap()
            .iter()
            .find(|e| e.name == b"link")
            .unwrap()
            .inode;
        let link = r.inode(link_ino).unwrap();
        assert_eq!(r.read_symlink(&link).unwrap(), target);
    }

    /// The byte offset of inode `number` within `bytes`, for the tests that reach past
    /// the accessors to corrupt one field. Group 0's table holds the low inode numbers
    /// every tree here uses.
    fn inode_offset(bytes: &[u8], number: u32) -> usize {
        let mut r = leniently(bytes);
        let inode_size = r.superblock().inode_size as usize;
        let table = r.group_descriptor(0).unwrap().inode_table as usize;
        table * 4096 + (number as usize - 1) * inode_size
    }

    /// Stamp inode `number` of `bytes` with the checksum of what it holds now, so that what a
    /// test edits in it is what a read meets, and not the checksum the edit leaves behind.
    fn reseal_inode(bytes: &mut [u8], number: u32) {
        let off = inode_offset(bytes, number);
        let (computed, size) = {
            let r = leniently(bytes);
            let size = r.sb.inode_size;
            let raw = &bytes[off..off + usize::from(size)];
            (r.inode_checksum(number, raw, &r.checksummer()).1, size)
        };
        put_u16(
            &mut bytes[off..],
            Inode::CHECKSUM_LO_OFFSET,
            computed as u16,
        );
        if Inode::has_checksum_hi(size, get_u16(&bytes[off..], 0x80)) {
            put_u16(
                &mut bytes[off..],
                Inode::CHECKSUM_HI_OFFSET,
                (computed >> 16) as u16,
            );
        }
    }

    /// Stamp the superblock of `bytes` with the checksum of what it holds now, as
    /// [`reseal_inode`] does an inode.
    fn reseal_superblock(bytes: &mut [u8]) {
        let sum = superblock_checksum(&bytes[1024..2048]);
        crate::bytes::put_u32(bytes, 1024 + SuperBlock::CHECKSUM_OFFSET, sum);
    }

    #[test]
    fn a_short_target_is_the_block_area_however_many_blocks_the_link_is_charged_for() {
        // A Linux kernel charges a link whose target is in its block area for an attribute
        // block as a whole `bigalloc` cluster (128 sectors at 64 KiB), and for the blocks of a
        // value kept in an inode of its own (24 sectors for 9,000 bytes), with `i_file_acl`
        // zero in the second case (observed). The target is still the area's bytes.
        let time = Timestamp::from_secs(1_700_000_000);
        let long = vec![b't'; 60];
        let src = TreeBuilder::new()
            .symlink(
                b"/short".to_vec(),
                b"/etc/passwd".to_vec(),
                Metadata::new(0o777, time),
            )
            .symlink(b"/long".to_vec(), long.clone(), Metadata::new(0o777, time));
        let pristine = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = {
            let mut r = Reader::open(std::io::Cursor::new(&pristine)).unwrap();
            r.lookup_no_follow(b"/short").expect("the link is there").0
        };
        for charged in [0u32, 8, 24, 128] {
            let mut bytes = pristine.clone();
            let at = inode_offset(&bytes, number);
            crate::ondisk::put_u32(&mut bytes[at..], 0x1C, charged);
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, inode) = r.lookup_no_follow(b"/short").expect("the link");
            assert_eq!(inode.blocks, u64::from(charged));
            assert_eq!(
                r.read_symlink(&inode).expect("read the target"),
                b"/etc/passwd",
                "charged for {charged} sectors"
            );
        }
        // Sixty bytes is the first length kept in a data block.
        let mut r = Reader::open(std::io::Cursor::new(&pristine)).unwrap();
        let (_, inode) = r.lookup_no_follow(b"/long").expect("the link");
        assert!(inode.blocks > 0, "a sixty-byte target owns a block");
        assert_eq!(r.read_symlink(&inode).expect("read the target"), long);
    }

    #[test]
    fn the_bytes_above_i_blocks_are_read_as_a_high_half_only_where_the_feature_says_so() {
        // Without `huge_file` the two bytes at 0x74 are not the block count's high half, and
        // without `64bit` the two at 0x76 are not the attribute block's. Read as high halves
        // they would charge the inode for blocks it does not own.
        //
        // No Linux-written image leaves those bytes set, which is why the differential gate,
        // built from `mke2fs` output, cannot see this.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().symlink(
            b"/short".to_vec(),
            b"/etc/passwd".to_vec(),
            Metadata::new(0o777, time),
        );
        let mut options = opts_no_csum();
        options.feature = FeatureSet::EXT2;
        let mut bytes = format(src, 16 * MIB, options).unwrap().into_bytes();

        let (number, target) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (number, inode) = r.lookup_no_follow(b"/short").expect("the link is there");
            (number, r.read_symlink(&inode).expect("read the target"))
        };
        assert_eq!(target, b"/etc/passwd", "the fixture is a fast symlink");

        // The ext2 fragment fields, and the padding word beside them, set to what a
        // filesystem another system wrote could leave there.
        let at = inode_offset(&bytes, number);
        crate::ondisk::put_u16(&mut bytes[at..], 0x74, 0xBEEF);
        crate::ondisk::put_u16(&mut bytes[at..], 0x76, 0xFACE);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, inode) = r
            .lookup_no_follow(b"/short")
            .expect("the link is still there");
        assert_eq!(
            inode.blocks, 0,
            "without huge_file the block count is i_blocks_lo alone"
        );
        assert_eq!(
            inode.file_acl, 0,
            "without 64bit the attribute block is i_file_acl alone"
        );
        assert_eq!(
            r.read_symlink(&inode).expect("read the target"),
            b"/etc/passwd",
            "the link still reads as the fast symlink it is"
        );
    }

    #[test]
    fn a_directory_entry_with_no_name_is_flagged_and_never_walked() {
        // `DirEntry::read_from` accepts a zero `name_len` beside a non-zero inode, so a
        // crafted directory holds an entry with no name at all. The path a walk would build
        // from it is the *directory's own* path with a trailing separator — so two such
        // siblings produce two entries at identical paths, contradicting what a walk
        // promises about them, and an archive writer renders one as a member ending in `/`,
        // which every tar reader takes for a directory and merges with the real entry of
        // that name.
        //
        // An empty name is not a name. The sink one module away says so, and the reader says
        // so in both families.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .file(b"/g".to_vec(), b"y".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();

        let block = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let root = r.inode(ROOT_INO).unwrap();
            usize::try_from(r.extent_leaves(&root).unwrap()[0].start).unwrap() * 4096
        };
        // The record for `f`, with its name length struck out. The inode stays, so the
        // record is live and the name is nothing.
        let mut off = block;
        loop {
            let (entry, rec_len) = DirEntry::read_from(&bytes[off..block + 4096], 4096).unwrap();
            if entry.name == b"f" {
                break;
            }
            off += rec_len;
        }
        bytes[off + 6] = 0;

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        // A strict read refuses rather than walking past it: an omission a caller is not
        // told about is a tree that looks complete and is not.
        assert!(matches!(r.walk(), Err(ReadError::HostileName { .. })));
        // A lenient read is the one that recovers, and no path it builds is the directory's
        // own with a trailing separator.
        let mut lenient = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let walked = lenient
            .walk()
            .expect("a lenient walk hands back what it can");
        for entry in &walked {
            assert!(
                !entry.path.is_empty() && !entry.path.ends_with(b"/"),
                "the walk built {:?} from a nameless entry",
                String::from_utf8_lossy(&entry.path)
            );
        }
        assert!(
            walked.iter().any(|e| e.path == b"/g"),
            "the entry beside it survives: {:?}",
            walked.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
        // And the scan says the directory holds a name no directory could.
        let report = r.scan();
        assert!(
            report.anomalies().iter().any(|a| {
                a.location.inode == Some(ROOT_INO)
                    && a.category == Category::Directory
                    && a.severity == Severity::Structural
            }),
            "the scan reports the nameless entry: {:#?}",
            report.anomalies()
        );
        assert!(!report.is_clean());
    }

    #[test]
    fn a_root_that_is_not_a_directory_is_refused_before_it_is_descended_into() {
        // Every descent below the root is guarded by `is_dir`, and so is each component
        // `resolve` walks through. The root was the one that was not, and it is the one an
        // image controls with a single mode word.
        //
        // The cost is not a wrong listing. A directory's logical length is bounded by what it
        // could materially hold; a regular file's is not, because a sparse file legitimately
        // claims far more than it stores. So a root inode with a regular-file mode and a
        // terabyte of claimed size sends the walk to build a block map at the full logical
        // size — tens of gigabytes of allocation from an image of a few kilobytes — before
        // there is a single entry to read. A test that reaches the old code path does not
        // fail; it takes the machine down, which is the point.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();

        let at = inode_offset(&bytes, ROOT_INO);
        // `i_mode` opens the inode and `i_size_lo` is four bytes in. Regular file, 1 TiB.
        crate::ondisk::put_u16(&mut bytes[at..], 0, 0o100_755);
        crate::ondisk::put_u32(&mut bytes[at..], 4, 0xFFFF_FFFF);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(
            matches!(
                r.walk(),
                Err(ReadError::RootNotADirectory {
                    file_type: 0o100_000
                })
            ),
            "a root that is not a directory is refused as that"
        );
        // And through the caller that takes a closure, which is the path every sink uses.
        let walked: Result<(), ReadError> = r.walk_with(|_, _| Ok(()));
        assert!(matches!(walked, Err(ReadError::RootNotADirectory { .. })));
        // A path resolved in it is a fault in the filesystem, where a path that names
        // nothing in a sound one is only absent.
        assert!(matches!(
            r.lookup(b"/"),
            Err(ReadError::RootNotADirectory { .. })
        ));
        assert!(matches!(
            not_found_or(b"/f", r.lookup(b"/f").unwrap_err()),
            TreeError::Malformed { .. }
        ));
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Inode
                    && a.severity == Severity::Structural
                    && a.location.inode == Some(ROOT_INO)),
            "{:?}",
            report.anomalies()
        );
    }

    /// An image without checksums holding `/a`, `/d` and `/d/f`, and the numbers of the
    /// three inodes.
    fn plain_tree_fixture() -> (Vec<u8>, u32, u32, u32) {
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/a".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .directory(b"/d".to_vec(), Metadata::new(0o755, time))
            .file(b"/d/f".to_vec(), b"y".to_vec(), Metadata::new(0o644, time));
        let bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
        let a = r.lookup(b"/a").unwrap().0;
        let d = r.lookup(b"/d").unwrap().0;
        let f = r.lookup(b"/d/f").unwrap().0;
        (bytes, a, d, f)
    }

    #[test]
    fn a_scan_names_an_inode_in_use_that_is_no_kind_of_file() {
        // An inode-table slot zeroed under a directory: the bitmap still marks it in use
        // and the root still names it. No checksum covers it on this image, so the inode's
        // own record is what there is to hold it to.
        let (mut bytes, _, d, _) = plain_tree_fixture();
        let at = inode_offset(&bytes, d);
        let inode_size = usize::from(
            Reader::open(std::io::Cursor::new(&bytes))
                .unwrap()
                .superblock()
                .inode_size,
        );
        bytes[at..at + inode_size].fill(0);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.location.inode == Some(d))
            .collect();
        assert_eq!(named.len(), 1, "{:?}", report.anomalies());
        assert_eq!(
            (named[0].severity, named[0].category),
            (Severity::Structural, Category::Inode)
        );
        // A strict walk refuses the tree at the name, and the scan above is what named it.
        assert!(matches!(
            r.walk(),
            Err(ReadError::BadInodeType { inode, file_type: 0 }) if inode == d
        ));
        // A lenient walk hands the inode out as it is recorded, and what was below it is
        // not reached.
        let mut lenient = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let paths: Vec<_> = lenient
            .walk()
            .unwrap()
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert!(paths.contains(&b"/d".to_vec()) && !paths.contains(&b"/d/f".to_vec()));
    }

    #[test]
    fn a_scan_names_a_directory_entry_whose_inode_the_bitmap_marks_free() {
        // Bit `n - 1` of group 0's inode bitmap is inode `n`. Cleared, the entry in `/d`
        // names an inode the bitmap says is free, and the inode itself is untouched.
        let (mut bytes, _, d, f) = plain_tree_fixture();
        let bitmap = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.group_descriptor(0).unwrap().inode_bitmap as usize * 4096
        };
        let bit = f as usize - 1;
        assert_ne!(bytes[bitmap + bit / 8] & (1 << (bit % 8)), 0, "in use");
        bytes[bitmap + bit / 8] &= !(1 << (bit % 8));

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.category == Category::Directory)
            .collect();
        assert_eq!(named.len(), 1, "{:?}", report.anomalies());
        assert_eq!(named[0].location.inode, Some(d), "located at the directory");
        assert!(named[0].detail.contains(&format!("inode {f}")));
    }

    #[test]
    fn a_symlink_owning_a_data_block_reads_its_target_from_the_block() {
        // A link whose block area is an extent tree keeps its target in the blocks the tree
        // maps, however short its size field says it is. Splitting on the length alone
        // would return the extent header that sits in the area as the target. The size that
        // is wrong is what a strict read refuses the link for.
        let time = Timestamp::from_secs(1_700_000_000);
        let target = vec![b'p'; 200];
        let src = TreeBuilder::new().symlink(
            b"/link".to_vec(),
            target.clone(),
            Metadata::new(0o777, time),
        );
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let ino = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.lookup_no_follow(b"/link").expect("lookup /link").0
        };
        let off = inode_offset(&bytes, ino);
        // i_size_lo sits at inode offset 0x04. Shortened to a length the inline area
        // could have held, while the target stays in the data block the inode owns.
        crate::ondisk::put_u32(&mut bytes[off..], 0x04, 40);
        reseal_inode(&mut bytes, ino);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let link = r.inode(ino).unwrap();
        assert!(link.blocks > 0, "the symlink owns a data block");
        assert!(matches!(
            r.read_symlink(&link),
            Err(ReadError::BadLinkTarget { .. })
        ));
        assert_eq!(
            leniently(&bytes).read_symlink(&link).unwrap(),
            target,
            "the target came from the block the inode owns, not from its block area"
        );
    }

    #[test]
    fn a_fast_symlink_carrying_an_attribute_block_still_reads_inline() {
        // An external attribute block is charged to `i_blocks`, so a link whose target is
        // in its block area owns a block without keeping its target in one. The target's
        // length decides where it is, and the block count is not consulted.
        let time = Timestamp::from_secs(1_700_000_000);
        let target = b"/proc/self/mounts".to_vec();
        let src = TreeBuilder::new()
            .symlink(
                b"/mtab".to_vec(),
                target.clone(),
                Metadata::new(0o777, time),
            )
            .xattr(b"user.blob".to_vec(), vec![0xAB; 300]);
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let (_, link) = r.lookup_no_follow(b"/mtab").expect("lookup /mtab");

        assert_ne!(link.file_acl, 0, "the attribute set spilled to a block");
        assert_ne!(link.blocks, 0, "which is charged to i_blocks");
        assert_eq!(r.read_symlink(&link).unwrap(), target);
    }

    #[test]
    fn a_link_sized_past_its_block_area_is_refused_rather_than_read_as_text() {
        // A size of sixty or more says the target is in a data block, and this link's area
        // holds a target's text instead. Read as the map its size says it has, the text's
        // bytes name blocks outside the filesystem, and the read refuses rather than handing
        // back bytes the size does not describe.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().symlink(
            b"/mtab".to_vec(),
            b"/proc/self/mounts".to_vec(),
            Metadata::new(0o777, time),
        );
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let ino = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.lookup_no_follow(b"/mtab").expect("lookup /mtab").0
        };
        let off = inode_offset(&bytes, ino);
        crate::ondisk::put_u32(&mut bytes[off..], 0x04, 100);
        reseal_inode(&mut bytes, ino);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let link = r.inode(ino).unwrap();
        assert!(
            matches!(
                r.read_symlink(&link),
                Err(ReadError::OutOfRange { what: "block", .. })
            ),
            "the area's text is no block map"
        );
    }

    #[test]
    fn a_stored_acl_that_is_not_an_acl_is_refused_and_reported() {
        // The attribute parses; its value does not. Handing the stored bytes back would
        // give a consumer something it installs as an ACL and the kernel refuses, so the
        // read fails — and the scan is what says which inode holds it.
        let time = Timestamp::from_secs(1_700_000_000);
        // A list naming a user, which the file stores: a minimal one would be its mode.
        let acl = crate::acl::Acl::new(vec![
            crate::acl::AclEntry {
                who: crate::acl::AclQualifier::UserObj,
                perm: crate::acl::Acl::READ | crate::acl::Acl::WRITE,
            },
            crate::acl::AclEntry {
                who: crate::acl::AclQualifier::User(1000),
                perm: crate::acl::Acl::READ,
            },
            crate::acl::AclEntry {
                who: crate::acl::AclQualifier::GroupObj,
                perm: crate::acl::Acl::READ,
            },
            crate::acl::AclEntry {
                who: crate::acl::AclQualifier::Mask,
                perm: crate::acl::Acl::READ,
            },
            crate::acl::AclEntry {
                who: crate::acl::AclQualifier::Other,
                perm: crate::acl::Acl::READ,
            },
        ])
        .expect("a well-formed ACL");
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(crate::acl::Acl::ACCESS_NAME.to_vec(), acl.encode());
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        // Find the stored form in the image and give it a version no ACL has. The pattern
        // is the whole encoded value, so it names the one place the ACL lives.
        let stored = crate::ondisk::encode_acl(&acl);
        let at = bytes
            .windows(stored.len())
            .position(|w| w == stored.as_slice())
            .expect("the stored ACL is in the image");
        bytes[at] = 0x07;
        // The value is kept in the inode, whose checksum covers it.
        let ino = leniently(&bytes).lookup(b"/f").expect("lookup /f").0;
        reseal_inode(&mut bytes, ino);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (ino, _) = r.lookup(b"/f").expect("lookup /f");
        let inode = r.inode(ino).expect("the inode still reads");
        assert!(
            matches!(r.xattrs(&inode), Err(ReadError::MalformedAcl { .. })),
            "a value that is not an ACL has no form to be read back in"
        );

        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Xattr && a.location.inode == Some(ino))
            .expect("the scan names the inode holding it");
        assert_eq!(found.severity, Severity::Structural);
    }

    #[test]
    fn an_attribute_block_pointer_past_the_filesystem_is_refused() {
        // A filesystem embedded in a larger disk image has bytes beyond its own block
        // count that a pointer can still reach. `i_file_acl` is checked against the
        // filesystem's block count exactly as a data-block pointer is, so it cannot read
        // a neighbouring partition's bytes back as this inode's attributes.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.blob".to_vec(), vec![0xAB; 300]);
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let (ino, blocks_count) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            (
                r.lookup(b"/f").expect("lookup /f").0,
                r.superblock().blocks_count,
            )
        };

        // The neighbour: one block past the filesystem, holding a well-formed attribute
        // block. Parsing it in isolation proves it is readable, so the bounds check is
        // the only thing that can stop the read below.
        let planted = crate::xattr::Xattr {
            name: b"user.neighbour".to_vec(),
            value: b"from the next partition".to_vec(),
        };
        let neighbour = crate::ondisk::encode_block(std::slice::from_ref(&planted), 4096);
        assert_eq!(
            crate::ondisk::parse_block(&neighbour).unwrap(),
            vec![planted],
            "the planted block is a readable attribute block"
        );
        let at = usize::try_from(blocks_count).unwrap() * 4096;
        bytes.resize(at + 4096, 0);
        bytes[at..at + 4096].copy_from_slice(&neighbour);

        // i_file_acl_lo sits at inode offset 0x68.
        let off = inode_offset(&bytes, ino);
        crate::ondisk::put_u32(
            &mut bytes[off..],
            0x68,
            u32::try_from(blocks_count).unwrap(),
        );
        reseal_inode(&mut bytes, ino);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        assert_eq!(inode.file_acl, blocks_count);
        assert!(
            matches!(
                r.xattrs(&inode),
                Err(ReadError::OutOfRange { what: "block", index }) if index == blocks_count
            ),
            "an attribute block outside the filesystem was read: {:?}",
            r.xattrs(&inode)
        );
    }

    /// Plant `block` one block past the end of `bytes`, which the caller has arranged to
    /// be exactly the filesystem's own length, and return the block number it occupies.
    ///
    /// This is the neighbour every boundary test needs: bytes that sit inside the source
    /// and outside the filesystem, so a reference reaching them is stopped by the
    /// filesystem's bound rather than by the source running out. Each such test plants
    /// something a reader would happily accept if it got there, so what is being asserted
    /// is the bound and not the plant.
    fn plant_beyond(bytes: &mut Vec<u8>, block: &[u8]) -> u64 {
        let at = bytes.len();
        assert_eq!(at % 4096, 0, "the image ends on a block boundary");
        bytes.extend_from_slice(block);
        (at / 4096) as u64
    }

    #[test]
    fn a_superblock_whose_geometry_would_scan_nothing_is_refused_at_open() {
        // `group_count` is the addressable span over `s_blocks_per_group`, rounded up,
        // and every scan loop runs once per group — so a field that makes the count zero
        // makes every verdict "clean" without a byte being examined. The divisor fields
        // have been refused at open for exactly that reason; these are the two fields of
        // the subtraction, which reach the same zero through the other side. Lenient,
        // because the forensic caller a scan verdict serves opens leniently.
        let image = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        // The total inode count is the third way to the same verdict: at zero it hides
        // every inode, the root among them, so the inode loop runs and examines nothing. It
        // is held to the per-group count times the group count, which is what the family's
        // own library holds it to, so one inode either side of that is refused as well.
        let total = SuperBlock::read_from(&image[1024..2048])
            .expect("the superblock")
            .inodes_count;
        // Offsets into the primary superblock at byte 1024: `s_inodes_count` at 0x00,
        // `s_blocks_count_lo` at 0x04, `s_first_data_block` at 0x14.
        for (field, offset, value) in [
            ("s_inodes_count", 0x00usize, 0u32),
            ("s_inodes_count", 0x00, total - 1),
            ("s_inodes_count", 0x00, total + 1),
            ("s_blocks_count", 0x04, 0),
            ("s_first_data_block", 0x14, 0xffff_ffff),
        ] {
            let mut mangled = image.clone();
            crate::ondisk::put_u32(&mut mangled[1024..], offset, value);
            let refused = Reader::open_with(
                std::io::Cursor::new(&mangled),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .map(|_| ());
            assert!(
                matches!(
                    &refused,
                    Err(ReadError::Parse(ParseError::InvalidField { field: f, value: v, .. }))
                        if *f == field && *v == u64::from(value)
                ),
                "{field} = {value}: {refused:?}"
            );
        }

        // A total that agrees with its groups and stops short of the root: one inode in one
        // group. The 64 MiB image is one group of 4 KiB blocks.
        let mut rootless = image.clone();
        crate::ondisk::put_u32(&mut rootless[1024..], 0x28, 1);
        crate::ondisk::put_u32(&mut rootless[1024..], 0x00, 1);
        let refused = Reader::open_with(
            std::io::Cursor::new(&rootless),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .map(|_| ());
        assert!(
            matches!(
                &refused,
                Err(ReadError::Parse(ParseError::InvalidField {
                    field: "s_inodes_count",
                    value: 1,
                    ..
                }))
            ),
            "a geometry with no root inode: {refused:?}"
        );

        // A total the product of a block count's groups and their inodes passes 64 bits to
        // reach again. The block count is the only 64-bit field of the three, and at eight
        // blocks to a group it is what a group count past fifty bits fits in.
        let per_group = SuperBlock::read_from(&image[1024..2048])
            .expect("the superblock")
            .inodes_per_group;
        assert!(per_group.is_power_of_two() && total == per_group);
        let wrapping = (1u64 << (64 - per_group.trailing_zeros())) + 1;
        let blocks = wrapping * 8;
        let mut wrapped = image.clone();
        crate::ondisk::put_u32(&mut wrapped[1024..], 0x04, blocks as u32);
        crate::ondisk::put_u32(&mut wrapped[1024..], 0x150, (blocks >> 32) as u32);
        crate::ondisk::put_u32(&mut wrapped[1024..], 0x20, 8);
        let read = SuperBlock::read_from(&wrapped[1024..2048]).expect("the superblock");
        assert_eq!((read.blocks_count, read.blocks_per_group), (blocks, 8));
        let refused = Reader::open_with(
            std::io::Cursor::new(&wrapped),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .map(|_| ());
        assert!(
            matches!(
                &refused,
                Err(ReadError::Parse(ParseError::InvalidField {
                    field: "s_inodes_count",
                    ..
                }))
            ),
            "a product past 64 bits: {refused:?}"
        );

        // The subtraction's other zero: at a one-kibibyte block the canonical first data
        // block is one, so a block count of one passes a zero check and a first-data-block
        // check while the addressable span is still nothing. The refusal has to compare
        // the two fields, not each against a constant.
        let mut small = opts_no_csum();
        small.feature = small.feature.with_block_size(1024);
        let image = format(TreeBuilder::new(), 16 * MIB, small)
            .unwrap()
            .into_bytes();
        let mut mangled = image.clone();
        crate::ondisk::put_u32(&mut mangled[1024..], 0x04, 1);
        let refused = Reader::open_with(
            std::io::Cursor::new(&mangled),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .map(|_| ());
        assert!(
            matches!(
                &refused,
                Err(ReadError::Parse(ParseError::InvalidField {
                    field: "s_blocks_count",
                    value: 1,
                    ..
                }))
            ),
            "one block at a one-kibibyte block size scans nothing: {refused:?}"
        );
    }

    #[test]
    fn an_inode_table_pointed_past_the_filesystem_is_refused() {
        // A group descriptor is what says where its group's inodes live, so a descriptor
        // pointing past the filesystem's final block would have the reader take an inode —
        // the root among them — out of the bytes that follow an embedded image. Every
        // property of that inode would then be the surrounding disk's to choose: its mode,
        // its mapping, its inline symlink target.
        let mut bytes = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let (table, blocks_count, inode_size) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            (
                usize::try_from(r.group_descriptor(0).unwrap().inode_table).unwrap(),
                r.superblock().blocks_count,
                usize::from(r.superblock().inode_size),
            )
        };
        assert_eq!(bytes.len() as u64, blocks_count * 4096);

        // The neighbour: a copy of the real table's first block, with the root inode turned
        // into a symlink. An unbounded read reports that inode as the root, so the mode is
        // what makes the escape visible from outside.
        let mut planted = bytes[table * 4096..table * 4096 + 4096].to_vec();
        // The root is inode 2, the table's second slot, and `i_mode` opens an inode record.
        put_u16(&mut planted, inode_size, 0o120777);
        let neighbour = plant_beyond(&mut bytes, &planted);
        assert_eq!(neighbour, blocks_count);
        // Group 0's descriptor opens the block after the superblock's, and
        // `bg_inode_table_lo` sits at descriptor offset 0x08.
        crate::ondisk::put_u32(&mut bytes[4096..], 0x08, u32::try_from(neighbour).unwrap());

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(
            matches!(
                r.inode(2),
                Err(ReadError::OutOfRange {
                    what: "inode",
                    index: 2
                })
            ),
            "the root inode was read from past the filesystem: {:?}",
            r.inode(2)
        );
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| { a.category == Category::Inode && a.severity == Severity::Structural }),
            "the scan reports the unreachable inode table: {report:?}"
        );
    }

    #[test]
    fn an_inode_at_the_end_of_a_table_that_runs_past_the_filesystem_is_refused() {
        // The bound is on the inode's own bytes, not on the block its table starts in: a
        // table beginning inside the filesystem and running past its final block holds
        // inodes on both sides of the boundary, and only the ones wholly inside it are
        // this filesystem's.
        let mut bytes = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let (blocks_count, inode_size, ipg) = {
            let r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            (
                r.superblock().blocks_count,
                u64::from(r.superblock().inode_size),
                u64::from(r.superblock().inodes_per_group),
            )
        };
        // A table beginning in the filesystem's final block: its first inodes sit inside
        // and every one after them does not.
        let table = blocks_count - 1;
        crate::ondisk::put_u32(&mut bytes[4096..], 0x08, u32::try_from(table).unwrap());
        // A neighbour holding a copy of the group's inodes, so the reads below are stopped
        // by the boundary rather than by the source ending.
        plant_beyond(&mut bytes, &vec![0u8; 4096]);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let per_block = 4096 / inode_size;
        // The last inode of the final block reads; the first past it does not.
        assert!(r.inode(u32::try_from(per_block).unwrap()).is_ok());
        let outside = u32::try_from(per_block + 1).unwrap();
        assert!(outside <= u32::try_from(ipg).unwrap());
        assert!(
            matches!(
                r.inode(outside),
                Err(ReadError::OutOfRange { what: "inode", .. })
            ),
            "an inode past the filesystem's final block was read: {:?}",
            r.inode(outside)
        );
    }

    #[test]
    fn a_name_whose_inode_lies_past_the_filesystem_is_refused_strictly_and_passed_leniently() {
        // Group 0's table moved to the filesystem's final block, holding a copy of the table's
        // first block: the inodes of that block read, and every name whose inode lies past it
        // leads nowhere.
        let time = crate::Timestamp::from_secs(1_700_000_000);
        let mut tree = TreeBuilder::new();
        for f in 0..8u8 {
            tree = tree.file(
                format!("/f{f}").into_bytes(),
                vec![f; 100],
                crate::source::Metadata::new(0o644, time),
            );
        }
        let mut bytes = format(tree, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (table, blocks_count, per_block, whole) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let whole: Vec<(Vec<u8>, u32)> = r
                .walk()
                .unwrap()
                .into_iter()
                .map(|entry| (entry.path, entry.number))
                .collect();
            (
                r.group_descriptor(0).unwrap().inode_table,
                r.superblock().blocks_count,
                4096 / u32::from(r.superblock().inode_size),
                whole,
            )
        };
        let last = blocks_count - 1;
        let (at, from) = (last as usize * 4096, table as usize * 4096);
        bytes.copy_within(from..from + 4096, at);
        crate::ondisk::put_u32(&mut bytes[4096..], 0x08, u32::try_from(last).unwrap());
        let gone: Vec<&[u8]> = whole
            .iter()
            .filter(|(_, number)| *number > per_block)
            .map(|(path, _)| path.as_slice())
            .collect();
        assert!(
            !gone.is_empty() && gone.len() < whole.len() - 1,
            "{whole:?}"
        );

        let mut strict = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(matches!(
            strict.walk(),
            Err(ReadError::OutOfRange { what: "inode", .. })
        ));
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut lenient = Reader::open_with(std::io::Cursor::new(&bytes), &lenient).unwrap();
        let walked: Vec<Vec<u8>> = lenient
            .walk()
            .expect("a lenient walk goes on past them")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        let kept: Vec<Vec<u8>> = whole
            .iter()
            .filter(|(_, number)| *number <= per_block)
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(walked, kept);
        let named: Vec<String> = FsTree::passed_deviations(&lenient)
            .findings()
            .iter()
            .map(|finding| finding.detail.clone())
            .collect();
        assert_eq!(named.len(), gone.len(), "{named:?}");
        for (detail, path) in named.iter().zip(&gone) {
            let path = crate::escape::printable(path);
            assert!(detail.starts_with(&format!("{path}: ")), "{detail}");
        }
    }

    #[test]
    fn an_inode_bitmap_pointed_past_the_filesystem_is_refused() {
        // Which inodes a group holds is read from its bitmap, and `flex_bg` permits that
        // bitmap anywhere — so the placement rule that would catch this on an ext2 image
        // says nothing here, and the filesystem's own bound is the whole of what stands
        // between a descriptor and the bytes after the image.
        let mut bytes = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let blocks_count = Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .superblock()
            .blocks_count;
        // The neighbour: a bitmap with every bit set, which an unbounded read would
        // enumerate as a group full of inodes that are not there.
        let neighbour = plant_beyond(&mut bytes, &vec![0xffu8; 4096]);
        // `bg_inode_bitmap_lo` is at descriptor offset 0x04.
        crate::ondisk::put_u32(&mut bytes[4096..], 0x04, u32::try_from(neighbour).unwrap());

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Bitmap && a.location.group == Some(0))
            .unwrap_or_else(|| panic!("the scan reports the unreachable bitmap: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
        assert_eq!(
            found.location.block,
            Some(blocks_count),
            "the anomaly names the block the descriptor pointed at"
        );
    }

    #[test]
    fn an_extent_index_pointed_past_the_filesystem_is_refused() {
        // An index entry names the block holding a child node, and a tree is followed by
        // reading what it names. A child past the filesystem would have the mapping of a
        // file — which blocks it owns, and so which bytes it reads back — supplied from
        // outside the image.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (ino, blocks_count) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            (
                r.lookup(b"/f").expect("lookup /f").0,
                r.superblock().blocks_count,
            )
        };

        // The neighbour: a well-formed leaf node mapping a block of the filesystem. It
        // parses on its own, so nothing but the bound stops the walk from following it.
        let mut planted = vec![0u8; 4096];
        crate::extent::write_node(
            &ExtentNode::Leaves(vec![crate::ondisk::ExtentLeaf {
                block: 0,
                len: 1,
                start: 100,
                initialized: true,
            }]),
            crate::extent::node_capacity(4096),
            &mut planted,
        )
        .expect("the planted node is well formed");
        assert!(parse_node(&planted).is_ok());
        let neighbour = plant_beyond(&mut bytes, &planted);

        // Turn the file's inline root into a one-entry index node pointing at the
        // neighbour. `i_block` opens at inode offset 0x28, the header's `eh_depth` is six
        // bytes into it, and the entry that follows becomes an index entry whole — a leaf
        // and an index lay their twelve bytes out differently, so it is written as one.
        let off = inode_offset(&bytes, ino) + 0x28;
        put_u16(&mut bytes[off..], 6, 1);
        let entry = crate::ondisk::ExtentIdx {
            block: 0,
            leaf: neighbour,
        }
        .to_bytes();
        bytes[off + EXTENT_ENTRY_SIZE..off + 2 * EXTENT_ENTRY_SIZE].copy_from_slice(&entry);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        assert!(
            matches!(
                r.read_data(&inode),
                Err(ReadError::OutOfRange { what: "block", index }) if index == blocks_count
            ),
            "an extent node outside the filesystem was followed: {:?}",
            r.read_data(&inode)
        );
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::ExtentTree && a.location.inode == Some(ino))
            .unwrap_or_else(|| panic!("the scan reports the unreachable node: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
    }

    /// An image whose `/f` holds one block of `A`s, with its extent root replaced by an index
    /// node of `entries` and each `(block, node)` of `nodes` written at that block. Answers
    /// the image, `/f`'s inode, and the block holding its data.
    fn with_extent_tree(
        entries: impl Fn(u64) -> Vec<crate::ondisk::ExtentIdx>,
        nodes: impl Fn(u64, u64) -> Vec<(u64, ExtentNode)>,
        size: u64,
    ) -> (Vec<u8>, u32) {
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), vec![b'A'; 4096], Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (ino, data, free) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            let (ino, inode) = r.lookup(b"/f").expect("lookup /f");
            let data = r.extent_leaves(&inode).unwrap()[0].start;
            (ino, data, r.superblock().blocks_count - 100)
        };
        for (at, node) in nodes(free, data) {
            let at = usize::try_from(at).unwrap() * 4096;
            crate::extent::write_node(
                &node,
                crate::extent::node_capacity(4096),
                &mut bytes[at..at + 4096],
            )
            .expect("a well-formed node");
        }
        let at = inode_offset(&bytes, ino);
        let mut root = [0u8; 60];
        let depth = nodes(free, data)
            .iter()
            .map(|(_, n)| n.depth())
            .max()
            .unwrap_or(0)
            + 1;
        crate::extent::write_node(
            &ExtentNode::Index {
                depth,
                entries: entries(free),
            },
            4,
            &mut root,
        )
        .expect("a well-formed root");
        bytes[at + 0x28..at + 0x28 + 60].copy_from_slice(&root);
        crate::bytes::put_u32(&mut bytes, at + 0x04, size as u32);
        crate::bytes::put_u32(&mut bytes, at + 0x6C, (size >> 32) as u32);
        (bytes, ino)
    }

    #[test]
    fn a_node_is_at_the_depth_the_node_above_puts_it_at() {
        // A root records how far the leaves are below it. One recording more than its tree
        // has leads to leaves where it says index nodes are: every block is still mapped once,
        // and the tree is not the one the root describes. The pinned `e2fsck` refuses each.
        use crate::extent::MAX_EXTENT_DEPTH;
        use crate::ondisk::{ExtentIdx, ExtentLeaf};
        let (bytes, ino) = with_extent_tree(
            |free| {
                vec![ExtentIdx {
                    block: 0,
                    leaf: free,
                }]
            },
            |free, data| {
                let leaf = ExtentLeaf {
                    block: 0,
                    len: 1,
                    start: data,
                    initialized: true,
                };
                vec![(free, ExtentNode::Leaves(vec![leaf]))]
            },
            4096,
        );
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        assert!(r.read_data(&inode).is_ok(), "the root says one, and is one");
        // The depth is the header's fourth field, six bytes into the inode's own node.
        let depth = inode_offset(&bytes, ino) + 0x28 + 6;
        assert_eq!(bytes[depth..depth + 2], [1, 0]);
        for recorded in [2u16, MAX_EXTENT_DEPTH, MAX_EXTENT_DEPTH + 1, 254, u16::MAX] {
            let mut bytes = bytes.clone();
            bytes[depth..depth + 2].copy_from_slice(&recorded.to_le_bytes());
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let inode = r.inode(ino).unwrap();
            assert_eq!(
                r.read_data(&inode),
                Err(ReadError::BadExtentTree),
                "{recorded}"
            );
            assert!(
                scan_says(&bytes, &ReadError::BadExtentTree.to_string()),
                "{recorded}"
            );
        }
    }

    #[test]
    fn a_leaf_outside_its_index_range_is_refused_by_a_read_and_reported_by_a_scan() {
        // The root's entries give their subtrees [0, 100) and [100, ...), and the first holds
        // a leaf at logical block 5000. A read of the whole file walks both subtrees and finds
        // it; a read of block 5000 alone follows only the second, which has nothing there. A
        // tree that answers a block two ways is refused, and the scan says so.
        use crate::ondisk::{ExtentIdx, ExtentLeaf};
        let leaf = |block: u32, start: u64| {
            ExtentNode::Leaves(vec![ExtentLeaf {
                block,
                len: 1,
                start,
                initialized: true,
            }])
        };
        let (bytes, ino) = with_extent_tree(
            |free| {
                vec![
                    ExtentIdx {
                        block: 0,
                        leaf: free,
                    },
                    ExtentIdx {
                        block: 100,
                        leaf: free + 1,
                    },
                ]
            },
            |free, data| vec![(free, leaf(5000, data)), (free + 1, leaf(100, data))],
            5001 * 4096,
        );
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        assert_eq!(r.read_data(&inode), Err(ReadError::BadExtentTree));
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.location.inode == Some(ino)
                    && a.detail == ReadError::BadExtentTree.to_string()),
            "{:?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_lenient_read_maps_the_entries_of_a_node_that_are_in_order() {
        // Four blocks of a file, each its own leaf in the inode's root, one of them moved far
        // ahead of its place. A strict read refuses the map. A lenient one maps the three in
        // order and reads the fourth's place as the hole it leaves, keeping why: what the
        // image holds of the file is read, and zeros stand only for what the map does not give.
        let time = Timestamp::from_secs(1_700_000_000);
        let content: Vec<u8> = (0..4u8).flat_map(|k| vec![b'A' + k; 4096]).collect();
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), content.clone(), Metadata::new(0o644, time));
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (number, start) = {
            let mut r = leniently(&bytes);
            let (number, inode) = r.lookup(b"/f").unwrap();
            (number, r.data_blocks(&inode).unwrap()[0])
        };
        let mut root = [0u8; 60];
        let leaves: Vec<_> = [0u32, 192, 2, 3]
            .iter()
            .zip(0..)
            .map(|(&block, k)| crate::ondisk::ExtentLeaf {
                block,
                len: 1,
                start: start + k,
                initialized: true,
            })
            .collect();
        crate::extent::write_node(&ExtentNode::Leaves(leaves), 4, &mut root).unwrap();
        let at = inode_offset(&bytes, number) + Inode::BLOCK_OFFSET;
        bytes[at..at + 60].copy_from_slice(&root);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(number).unwrap();
        assert!(matches!(r.read_data(&inode), Err(ReadError::BadExtentTree)));
        let mut r = leniently(&bytes);
        let read = r.read_data(&inode).expect("a lenient read");
        let mut want = content;
        want[4096..8192].fill(0);
        assert_eq!(read, want);
        assert!(!r.passed_deviations().is_empty());
    }

    #[test]
    fn a_cyclic_extent_tree_is_reported_by_a_scan() {
        // A node whose index entry names the node itself. Every read refuses the tree; the
        // scan holds each inode's tree to reaching a node once, as a read does.
        use crate::ondisk::ExtentIdx;
        let (bytes, ino) = with_extent_tree(
            |free| {
                vec![ExtentIdx {
                    block: 0,
                    leaf: free,
                }]
            },
            |free, _| {
                vec![(
                    free,
                    ExtentNode::Index {
                        depth: 1,
                        entries: vec![ExtentIdx {
                            block: 0,
                            leaf: free,
                        }],
                    },
                )]
            },
            4096,
        );
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        assert_eq!(r.read_data(&inode), Err(ReadError::BadExtentTree));
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.location.inode == Some(ino)
                    && a.detail == ReadError::BadExtentTree.to_string()),
            "{:?}",
            report.anomalies()
        );
    }

    #[test]
    fn an_extent_header_whose_counts_disagree_is_reported() {
        // `eh_max` is the node's own account of what it can hold, and a walk that reads
        // only `eh_entries` never consults it. A header the kernel and `e2fsck` both call
        // corrupt would then be followed as a mapping and pass a scan as clean, which is
        // an integrity verdict on a structure no ext4 driver would accept.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let clean = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let ino = {
            let mut r = Reader::open(std::io::Cursor::new(&clean)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            r.lookup(b"/f").expect("lookup /f").0
        };
        let root = inode_offset(&clean, ino) + 0x28;

        // `i_block` opens with the header: `eh_entries` two bytes in, `eh_max` four.
        for (field, at, value) in [
            ("eh_max", 4u16, 0u16),
            ("eh_max", 4, 5), // one past the four the sixty-byte inline area holds
            ("eh_entries", 2, 2), // two entries in a node declaring room for one
        ] {
            let mut bytes = clean.clone();
            if field == "eh_entries" {
                put_u16(&mut bytes[root..], 4, 1);
            }
            put_u16(&mut bytes[root..], usize::from(at), value);

            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let inode = r.inode(ino).unwrap();
            assert!(
                matches!(
                    r.read_data(&inode),
                    Err(ReadError::Parse(ParseError::InvalidField {
                        structure: "ExtentHeader",
                        field: f,
                        ..
                    })) if f == field
                ),
                "a {field} of {value} was followed as a mapping: {:?}",
                r.read_data(&inode)
            );
            let report = r.scan();
            let found = report
                .anomalies()
                .iter()
                .find(|a| a.category == Category::ExtentTree && a.location.inode == Some(ino))
                .unwrap_or_else(|| panic!("a {field} of {value} is reported: {report:?}"));
            assert_eq!(found.severity, Severity::Structural);
            assert!(!report.is_clean());
        }
    }

    #[test]
    fn a_directory_entry_naming_an_inode_that_does_not_exist_is_refused() {
        // An entry's inode number is a reference, and the superblock's inode count bounds
        // it. Handing back an entry naming an inode the filesystem does not have leaves
        // the corruption to be discovered by whoever resolves it, and leaves a scan of the
        // whole image reporting nothing at all — the structural fault `e2fsck` names as an
        // entry with an invalid inode number.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        let (block, inodes_count) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            let root = r.inode(ROOT_INO).unwrap();
            let block = r.extent_leaves(&root).unwrap()[0].start;
            (
                usize::try_from(block).unwrap() * 4096,
                r.superblock().inodes_count,
            )
        };

        // The root's entry for `f`, made to name one inode past the last the filesystem
        // has. A directory record opens with its inode number.
        let mut off = block;
        loop {
            let (entry, rec_len) = DirEntry::read_from(&bytes[off..block + 4096], 4096).unwrap();
            if entry.name == b"f" {
                break;
            }
            off += rec_len;
        }
        let missing = inodes_count + 1;
        crate::ondisk::put_u32(&mut bytes[off..], 0, missing);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let root = r.inode(ROOT_INO).unwrap();
        assert_eq!(
            r.read_dir(&root).err(),
            Some(ReadError::DirEntryNoSuchInode { inode: missing }),
            "a directory listing handed back an entry naming inode {missing}"
        );
        // The walk reaches the same refusal through the same read, so no path is built
        // from an entry that resolves to nothing.
        assert!(r.walk().is_err());

        // A lenient read is the one that recovers, and it keeps what it can: the bad entry
        // is left out and the good ones beside it come back. Discarding the whole listing
        // over one reference would cost exactly what a forensic read is for — and it would
        // treat a bad reference and a name no directory can hold, two faults of the same
        // shape in the same record, in opposite ways.
        let mut lenient = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let root = lenient.inode(ROOT_INO).unwrap();
        let names: Vec<Vec<u8>> = lenient
            .read_dir(&root)
            .expect("a lenient read hands back what it can")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.iter().any(|n| n == b"."),
            "the good entries survive: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n == b"f"),
            "and the one naming nothing does not: {names:?}"
        );

        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Directory && a.location.inode == Some(ROOT_INO))
            .unwrap_or_else(|| panic!("the scan reports the bad reference: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
        assert!(
            found.detail.contains(&missing.to_string()),
            "the finding names the inode the entry pointed at: {found:?}"
        );
    }

    #[test]
    fn a_directory_record_that_does_not_frame_is_a_finding_and_not_only_a_refused_listing() {
        // A listing refuses a directory at its first record that does not frame, and the
        // scan names the same record — on an image without checksums, where nothing else
        // reads a directory's records, as much as on one with them. A checksum says the
        // bytes are the ones written, not that they describe records.
        let mut ext2 = opts();
        ext2.feature = FeatureSet::EXT2;
        let mut bytes = format(TreeBuilder::new(), 16 * MIB, ext2)
            .unwrap()
            .into_bytes();
        let block = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            let root = r.inode(ROOT_INO).unwrap();
            r.data_blocks(&root).unwrap()[0]
        };
        // The first record's `rec_len`, two bytes at offset 4 of the root's first block.
        let at = usize::try_from(block).unwrap() * 4096 + 4;
        bytes[at..at + 2].copy_from_slice(&0u16.to_le_bytes());

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let root = r.inode(ROOT_INO).unwrap();
        assert!(matches!(
            r.read_dir(&root),
            Err(ReadError::Parse(ParseError::InvalidField {
                structure: "DirEntry",
                field: "rec_len",
                value: 0,
            }))
        ));
        let report = r.scan();
        assert!(!report.is_clean(), "the scan is not clean");
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Directory && a.location.inode == Some(ROOT_INO))
            .unwrap_or_else(|| panic!("the scan names the root directory: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
        assert!(found.detail.contains("rec_len"), "{found:?}");
    }

    #[test]
    fn a_directory_entry_carrying_a_name_no_directory_can_hold_is_refused() {
        // The sibling of the test above, for the other field of the same record. A name
        // holding a path separator traverses out of its directory and a NUL truncates the
        // path a consumer builds; the kernel forbids both, so an image carrying one was
        // crafted. Leaving the entry out of the walk and saying nothing means an extraction
        // writes a tree missing files and reports success, which is the failure a reader of
        // hostile bytes must not have.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        let block = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "the image is clean before the edit");
            let root = r.inode(ROOT_INO).unwrap();
            usize::try_from(r.extent_leaves(&root).unwrap()[0].start).unwrap() * 4096
        };

        // The root's entry for `f`, its one-byte name overwritten with a path separator.
        // The record keeps its length and its reference, so the only thing wrong with the
        // directory is the name — which is what makes this a test of the name check and not
        // of the parser.
        let mut off = block;
        loop {
            let (entry, rec_len) = DirEntry::read_from(&bytes[off..block + 4096], 4096).unwrap();
            if entry.name == b"f" {
                break;
            }
            off += rec_len;
        }
        let (entry, _) = DirEntry::read_from(&bytes[off..block + 4096], 4096).unwrap();
        let named = entry.inode;
        bytes[off + 8] = b'/';

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let root = r.inode(ROOT_INO).unwrap();
        assert_eq!(
            r.read_dir(&root).err(),
            Some(ReadError::HostileName { inode: named }),
            "a directory listing handed back a name no directory can hold"
        );
        // The walk reaches the refusal through the same read, so no sink is ever offered a
        // path built from such a name — and no walk quietly omits the entry instead.
        assert!(r.walk().is_err());

        let mut lenient = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let root = lenient.inode(ROOT_INO).unwrap();
        let names: Vec<Vec<u8>> = lenient
            .read_dir(&root)
            .expect("a lenient read hands back what it can")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names.iter().any(|n| n == b"."),
            "the good entries survive: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains(&b'/')),
            "and the one no directory can hold does not: {names:?}"
        );

        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Directory && a.location.inode == Some(ROOT_INO))
            .unwrap_or_else(|| panic!("the scan reports the name: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
        assert!(!report.is_clean());
        // The detail says what is wrong without echoing the bytes that are wrong.
        assert!(
            !found.detail.contains('/'),
            "the finding does not render the name: {found:?}"
        );
    }

    #[test]
    fn the_descriptor_stride_ignores_s_desc_size_without_64bit() {
        // `s_desc_size` describes the group descriptor only under `64bit`. Without that
        // feature every descriptor is the 32-byte classic form whatever the word holds,
        // so the same filesystem must read identically however that word is set.
        // Honoring a stale 64 strides past every descriptor after the first, reading
        // group 1's from where group 2's would begin.
        let mut o = opts();
        o.feature.incompat = o.feature.incompat.without(Incompat::SIXTY_FOUR_BIT);
        o.grow = GrowReservation::None;
        let bytes = format(TreeBuilder::new(), 256 * MIB, o)
            .unwrap()
            .into_bytes();

        let pristine = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert_eq!(r.desc_size(), GroupDescriptor::SIZE_32);
            assert!(
                r.group_count() > 1,
                "the image must span more than one group for the stride to show"
            );
            (0..r.group_count())
                .map(|g| r.group_descriptor(g).unwrap())
                .collect::<Vec<_>>()
        };

        // s_desc_size sits at superblock offset 0xfe.
        let mut corrupt = bytes.clone();
        put_u16(&mut corrupt[1024..], 0xfe, GroupDescriptor::SIZE_64 as u16);
        reseal_superblock(&mut corrupt);

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        assert_eq!(r.desc_size(), GroupDescriptor::SIZE_32);
        let after: Vec<_> = (0..r.group_count())
            .map(|g| r.group_descriptor(g).unwrap())
            .collect();
        assert_eq!(
            after, pristine,
            "a meaningless s_desc_size moved the descriptors"
        );

        // And under `64bit` the field is what decides: the default profile sets both.
        let wide = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let r = Reader::open(std::io::Cursor::new(wide.as_bytes())).unwrap();
        assert!(r.feature().is_64bit());
        assert_eq!(r.desc_size(), GroupDescriptor::SIZE_64);
    }

    #[test]
    fn a_64bit_superblock_rejects_an_out_of_bounds_desc_size() {
        // Under `64bit` s_desc_size sets the descriptor stride and the width its checksum
        // covers, so the reader holds it to a power of two from the 64-byte descriptor up to
        // the block size. A 32-byte value would read
        // a 64-bit table at half its stride; a value past the block size would run each
        // descriptor beyond its block. Both are refused at open. The default profile is
        // `64bit`, and open validates structure before any checksum, so the corruption
        // surfaces as the field error, not a checksum mismatch.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        // s_desc_size sits at superblock offset 0xfe; the superblock starts at byte 1024.
        for bad in [32u16, 8192] {
            let mut corrupt = image.as_bytes().to_vec();
            put_u16(&mut corrupt[1024..], 0xfe, bad);
            assert!(
                matches!(
                    Reader::open(std::io::Cursor::new(&corrupt)),
                    Err(ReadError::Parse(ParseError::InvalidField {
                        field: "s_desc_size",
                        ..
                    }))
                ),
                "a 64bit image with s_desc_size={bad} must be refused at open"
            );
        }
        // The valid 64-byte value the default writes still opens.
        assert!(Reader::open(std::io::Cursor::new(image.as_bytes())).is_ok());
    }

    #[test]
    fn a_corrupted_index_tail_reserved_word_is_caught() {
        // The index checksum covers `dt_reserved` as it lies on disk and stands in four
        // zero bytes only for `dt_checksum` itself. Folding the whole tail as zeros
        // leaves the reserved word uncovered, so a bit flip there passes verification
        // unseen — the one case where the two derivations differ.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut o = opts();
        o.feature.block_size = 1024;
        o.grow = GrowReservation::None;

        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        for i in 0..64u32 {
            let mut name = format!("/d/entry-{i:04}").into_bytes();
            name.resize(b"/d/".len() + 200, b'x');
            src = src.file(name, Vec::new(), Metadata::new(0o644, time));
        }
        let mut bytes = format(src, 64 * MIB, o).unwrap().into_bytes();

        let (root_block, tail) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, dir) = r.lookup(b"/d").expect("the directory is present");
            assert!(
                dir.flags.contains(InodeFlags::INDEX),
                "the directory must be hash-indexed for it to have an index tail"
            );
            r.verify_checksums()
                .expect("it verifies clean to begin with");
            let block = r.data_blocks(&dir).unwrap()[0];
            let raw = r.block(block).unwrap();
            let limit = usize::from(get_u16(&raw, DX_ROOT_COUNT_OFFSET));
            (block, dx_tail_offset(DX_ROOT_COUNT_OFFSET, limit))
        };

        // dt_reserved opens the tail; dt_checksum follows it.
        let at = usize::try_from(root_block).unwrap() * 1024 + tail;
        assert_eq!(bytes[at..at + 4], [0; 4], "the writer leaves it zero");
        bytes[at] = 0xff;

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(
            matches!(
                r.verify_checksums(),
                Err(ReadError::ChecksumMismatch {
                    object: "directory block",
                    ..
                })
            ),
            "a flipped dt_reserved went unnoticed: {:?}",
            r.verify_checksums()
        );
    }

    #[test]
    fn unsupported_features_are_reported_by_name() {
        // A report that renders a real feature as a bare hexadecimal bit tells a reader
        // nothing to act on. Every bit ext4 defines is named — whether or not this crate
        // models it — and only a bit no ext4 feature claims stays hexadecimal.
        let d =
            describe_unsupported_incompat(0x0000_0100 | 0x0000_4000 | 0x0000_8000 | 0x8000_0000);
        for name in ["mmp", "large_dir", "inline_data", "0x80000000"] {
            assert!(d.contains(name), "{name} is missing from {d:?}");
        }
        let order: Vec<usize> = ["mmp", "large_dir", "inline_data", "0x80000000"]
            .iter()
            .map(|n| d.find(n).unwrap())
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "features are listed in ascending bit order: {d:?}"
        );
    }

    #[test]
    fn every_incompat_bit_is_named_by_exactly_one_table() {
        // Two tables name ext4's `incompat` vocabulary between them: the feature word
        // for what this crate models, and the diagnostic table for the rest. A bit in
        // both would be named twice in one report.
        for (name, bit) in UNMODELLED_INCOMPAT {
            assert_eq!(bit.count_ones(), 1, "{name} names exactly one bit");
            assert!(
                Incompat::from_bits(*bit).names().is_empty(),
                "{name} ({bit:#x}) is named by the feature word too"
            );
            // Some bits are followed without being modelled, because no formatter here could
            // be asked for them: `needs_recovery`, a state the reader resolves by replaying
            // the journal, `encrypt`, which the reader follows by refusing ciphertext inode by
            // inode, and five whose structures it reads and no formatter here writes. Every
            // other bit named only here is one the reader refuses.
            if [
                INCOMPAT_RECOVER,
                INCOMPAT_ENCRYPT,
                INCOMPAT_EA_INODE,
                INCOMPAT_LARGEDIR,
                INCOMPAT_INLINE_DATA,
                INCOMPAT_CASEFOLD,
                INCOMPAT_MMP,
            ]
            .contains(bit)
            {
                assert_ne!(bit & SUPPORTED_INCOMPAT, 0, "{name} is followed");
                continue;
            }
            assert_eq!(
                bit & SUPPORTED_INCOMPAT,
                0,
                "{name} ({bit:#x}) is a feature the reader claims to follow"
            );
        }
    }

    #[test]
    fn round_trips_inline_and_block_xattrs() {
        let time = Timestamp::from_secs(1_700_000_000);
        let cap = vec![
            0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let src = TreeBuilder::new()
            .directory(b"/bin".to_vec(), Metadata::new(0o755, time))
            // A small attribute set stays inline in the inode.
            .file(
                b"/bin/ping".to_vec(),
                b"elf".to_vec(),
                Metadata::new(0o755, time),
            )
            .xattr(b"security.capability".to_vec(), cap.clone())
            .xattr(b"user.note".to_vec(), b"hi".to_vec())
            // A large value overflows to an external xattr block.
            .file(b"/big".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.blob".to_vec(), vec![0xAB; 300]);
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let tree = walk_tree(&mut r);

        let ping = &tree[&b"/bin/ping".to_vec()];
        assert_eq!(ping.file_acl, 0, "small set stays inline, no acl block");
        let mut got = r.xattrs(ping).unwrap();
        got.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, b"security.capability");
        assert_eq!(got[0].value, cap);
        assert_eq!(got[1].name, b"user.note");

        let big = &tree[&b"/big".to_vec()];
        assert_ne!(big.file_acl, 0, "large value spilled to a block");
        let blob = r.xattrs(big).unwrap();
        assert_eq!(blob.len(), 1);
        assert_eq!(blob[0].name, b"user.blob");
        assert_eq!(blob[0].value, vec![0xAB; 300]);
    }

    /// An image whose `/f` keeps `user.note` in its inode and whose `/v` holds `held`, with
    /// the note's entry patched to name `/v`'s inode for a value of `declared` bytes, and
    /// `/v` given `size` and the flag of an inode holding a value. `feature` sets `ea_inode`.
    fn value_inode_image(held: &[u8], declared: u32, size: u64, feature: bool) -> Vec<u8> {
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.note".to_vec(), b"hi".to_vec())
            .file(b"/v".to_vec(), held.to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (f, v) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            (r.lookup(b"/f").unwrap().0, r.lookup(b"/v").unwrap().0)
        };
        if feature {
            bytes[1024 + 0x60 + 1] |= 0x04;
        }
        let at = inode_offset(&bytes, f);
        let region = at + 128 + usize::from(get_u16(&bytes, at + 0x80));
        assert_eq!(get_u32(&bytes, region), 0xEA02_0000, "an in-inode region");
        let entry = region + 4;
        bytes[entry + 4..entry + 8].copy_from_slice(&v.to_le_bytes());
        bytes[entry + 8..entry + 12].copy_from_slice(&declared.to_le_bytes());
        let at = inode_offset(&bytes, v);
        let flags = get_u32(&bytes, at + 0x20) | InodeFlags::EA_INODE.bits();
        bytes[at + 0x20..at + 0x24].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 0x04..at + 0x08].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[at + 0x6C..at + 0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        bytes
    }

    /// The attribute faults a scan of `bytes` reports against `/f`, and what `xattrs` of
    /// `/f` answers.
    ///
    /// The answer is a strict read's. Where it refuses the value, a lenient read leaves the
    /// attribute out and keeps why.
    fn value_inode_outcome(bytes: &[u8]) -> (Vec<String>, Result<Vec<Xattr>, ReadError>) {
        let mut r = leniently(bytes);
        let (_, f) = r.lookup(b"/f").unwrap();
        let found = r
            .scan()
            .anomalies()
            .iter()
            .map(|a| a.detail.clone())
            .filter(|d| d.contains("keeps its value in"))
            .collect();
        let read = Reader::open(std::io::Cursor::new(bytes))
            .unwrap()
            .xattrs(&f);
        if read.is_err() {
            assert_eq!(r.xattrs(&f).expect("a lenient read"), Vec::new());
            assert!(!r.passed_deviations().is_empty());
        }
        (found, read)
    }

    #[test]
    fn an_attribute_that_does_not_read_is_left_out_of_a_lenient_read() {
        // Three ways an attribute does not read: an entry of an inode's region declaring more
        // value than the region holds, which ends the list there; an entry whose value lies on
        // the list of names; and an attribute block that is not one. A strict read refuses the
        // inode's attributes. A lenient one gives every attribute that reads, keeps what it
        // left out, and a walk stating every node goes on past it.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.a".to_vec(), b"one".to_vec())
            .xattr(b"user.b".to_vec(), b"two".to_vec())
            .file(b"/g".to_vec(), b"y".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.c".to_vec(), b"three".to_vec())
            .xattr(b"user.big".to_vec(), vec![0xab; 3000]);
        let image = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (f, g, block) = {
            let mut r = leniently(&image);
            let (f, _) = r.lookup(b"/f").unwrap();
            let (g, inode) = r.lookup(b"/g").unwrap();
            assert_ne!(inode.file_acl, 0, "the large value is in a block");
            (f, g, inode.file_acl as usize)
        };
        let region = |bytes: &[u8], number: u32| {
            let at = inode_offset(bytes, number);
            let region = at + 128 + usize::from(get_u16(bytes, at + 0x80));
            assert_eq!(get_u32(bytes, region), 0xEA02_0000, "an in-inode region");
            region + 4
        };
        let names = |attrs: Vec<Xattr>| attrs.into_iter().map(|x| x.name).collect::<Vec<_>>();
        // An entry is sixteen bytes and its name; `user.a`'s stored name is one byte.
        let second = |bytes: &[u8]| region(bytes, f) + (16 + 1usize).next_multiple_of(4);
        let cases: [(&str, u32, Damage<'_>, &[&[u8]]); 3] = [
            (
                "a value past the region",
                f,
                &|b| {
                    let at = second(b) + 8;
                    b[at..at + 4].copy_from_slice(&4096u32.to_le_bytes());
                },
                &[b"user.a"],
            ),
            (
                "a value on the list",
                f,
                &|b| {
                    let at = second(b) + 2;
                    b[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
                },
                &[b"user.a"],
            ),
            (
                "a block that is not one",
                g,
                &|b| b[block * 4096] ^= 0xff,
                &[b"user.c"],
            ),
        ];
        for (what, number, damage, left) in cases {
            let mut bytes = image.clone();
            damage(&mut bytes);
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let inode = r.inode(number).unwrap();
            assert!(r.xattrs(&inode).is_err(), "{what}");
            assert!(
                r.walk_tree::<TreeError, _>(|r, e| r.stat(&e.node, &Synthesis::new()).map(drop))
                    .is_err(),
                "{what}"
            );

            let mut r = leniently(&bytes);
            let inode = r.inode(number).unwrap();
            assert_eq!(
                names(r.xattrs(&inode).expect("a lenient read")),
                left,
                "{what}"
            );
            let kept = r.passed_deviations().findings();
            assert!(
                kept.iter().any(|k| k
                    .coordinates
                    .iter()
                    .any(|(word, at)| word == "inode" && *at == u64::from(number))),
                "{what}: {kept:?}"
            );
            let mut stated = 0;
            r.walk_tree::<TreeError, _>(|r, e| {
                stated += 1;
                r.stat(&e.node, &Synthesis::new()).map(drop)
            })
            .expect("a lenient walk");
            assert_eq!(stated, 4, "{what}");
        }
    }

    #[test]
    fn a_directorys_size_takes_its_high_word_under_large_dir_alone() {
        // The word at 0x6c is ext2's `i_dir_acl` on a directory, so it is no part of the size
        // unless `large_dir`, the feature for directories past 2 GiB, says it is.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let mut patched = bytes.clone();
        let at = inode_offset(&patched, ROOT_INO) + 0x6c;
        patched[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        let size = |bytes: &[u8]| {
            let mut r = Reader::open(std::io::Cursor::new(bytes)).unwrap();
            r.inode(ROOT_INO).unwrap().size
        };
        let low = size(&bytes);
        assert_eq!(
            size(&patched),
            low,
            "without large_dir the word is not the size's"
        );
        patched[1024 + 0x60 + 1] |= 0x40;
        assert_eq!(size(&patched), low | 1 << 32, "under large_dir it is");
    }

    #[test]
    fn an_uninit_flag_without_its_feature_is_reported_and_not_honoured() {
        // Without `uninit_bg` or `metadata_csum`, `bg_flags` means nothing. Honouring a set
        // `INODE_UNINIT` there would hide every inode of the group from a scan — here a file
        // carrying the hash-index flag, which the scan reports — so the flag is reported and
        // the group read as any other.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let f = Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .lookup(b"/f")
            .unwrap()
            .0;
        let at = inode_offset(&bytes, f) + 0x20;
        let flags = get_u32(&bytes, at) | InodeFlags::INDEX.bits();
        bytes[at..at + 4].copy_from_slice(&flags.to_le_bytes());
        // Group 0's descriptor opens block 1, and `bg_flags` is its word at 0x12.
        bytes[4096 + 0x12] |= 1;
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        let has = |want: &ReadError| {
            report
                .anomalies()
                .iter()
                .any(|a| a.detail == want.to_string())
        };
        assert!(
            has(&ReadError::UninitFlagWithoutFeature { group: 0, flags: 1 }),
            "{:?}",
            report.anomalies()
        );
        assert!(
            has(&ReadError::IndexFlagOnNonDirectory { inode: f }),
            "the group's inodes are still examined: {:?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_value_kept_in_an_inode_reads_from_it_when_the_inode_holds_it() {
        let held = b"the value".to_vec();
        let bytes = value_inode_image(&held, 9, 9, true);
        let (found, got) = value_inode_outcome(&bytes);
        assert!(found.is_empty(), "{found:?}");
        let got = got.expect("the attributes");
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].name.as_slice(), got[0].value.clone()),
            (&b"user.note"[..], held)
        );
    }

    #[test]
    fn a_value_inode_is_refused_without_the_feature_that_defines_one() {
        // Without `ea_inode` the entry's inode field has no meaning, so it names nothing a
        // read follows, whatever that inode holds.
        let bytes = value_inode_image(b"the value", 9, 9, false);
        let (found, got) = value_inode_outcome(&bytes);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("does not have ea_inode"), "{found:?}");
        assert!(
            matches!(got, Err(ReadError::BadValueInode { .. })),
            "{got:?}"
        );
    }

    #[test]
    fn a_value_declared_past_what_an_attribute_holds_is_refused_before_it_is_read() {
        // A value inode's size is the entry's own claim and a sparse inode holds any length
        // for nothing, so a value past the 64 KiB an attribute may hold is refused before a
        // byte of it is allocated. A read of this one whole is three gibibytes of zeros.
        let bytes = value_inode_image(b"the value", 0xC000_0000, 0xC000_0000, true);
        let (found, got) = value_inode_outcome(&bytes);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("longer than the 65536 bytes"),
            "{found:?}"
        );
        assert!(
            matches!(got, Err(ReadError::BadValueInode { .. })),
            "{got:?}"
        );
    }

    #[test]
    fn a_value_inode_the_filesystem_lacks_is_reported_by_a_scan() {
        // The scan reports what a read refuses: an entry naming an inode past the count is
        // a value inode that is not one, and `xattrs` refuses it the same way.
        let mut bytes = value_inode_image(b"the value", 9, 9, true);
        let f = Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .lookup(b"/f")
            .unwrap()
            .0;
        let at = inode_offset(&bytes, f);
        let entry = at + 128 + usize::from(get_u16(&bytes, at + 0x80)) + 4;
        bytes[entry + 4..entry + 8].copy_from_slice(&99_999u32.to_le_bytes());
        let (found, got) = value_inode_outcome(&bytes);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("not an inode the filesystem has"),
            "{found:?}"
        );
        assert!(
            matches!(got, Err(ReadError::BadValueInode { inode: 99_999, .. })),
            "{got:?}"
        );
    }

    #[test]
    fn a_xattr_set_splits_between_the_inode_and_its_block() {
        // `user.huge` alone fills a whole 4096-byte attribute block, so the set only
        // exists on disk because `user.tiny` stays inline: one inode carrying both
        // regions at once, the state a kernel-written inode holds such a set in.
        let time = Timestamp::from_secs(1_700_000_000);
        let huge = vec![0xAA; 4040];
        let tiny = vec![0xBB; 60];
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.huge".to_vec(), huge.clone())
            .xattr(b"user.tiny".to_vec(), tiny.clone());
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let tree = walk_tree(&mut r);

        let f = &tree[&b"/f".to_vec()];
        assert_ne!(f.file_acl, 0, "the huge value spilled to a block");
        let inline = parse_inline(&f.inline_xattr).unwrap();
        assert_eq!(inline.len(), 1, "the tiny value stayed inline");
        assert_eq!(inline[0].name, b"user.tiny");
        let mut got = r.xattrs(f).unwrap();
        got.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(got.len(), 2, "both regions read back as one set");
        assert_eq!(got[0].name, b"user.huge");
        assert_eq!(got[0].value, huge);
        assert_eq!(got[1].name, b"user.tiny");
        assert_eq!(got[1].value, tiny);
    }

    #[test]
    fn round_trips_device_fifo_and_socket_nodes() {
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/dev".to_vec(), m(0o755))
            .char_device(b"/dev/null".to_vec(), 1, 3, m(0o666))
            .block_device(b"/dev/sda".to_vec(), 8, 0, m(0o660))
            .fifo(b"/dev/initctl".to_vec(), m(0o600))
            .socket(b"/dev/log".to_vec(), m(0o666));
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let tree = walk_tree(&mut r);

        let null = &tree[&b"/dev/null".to_vec()];
        assert_eq!(null.mode & 0o170000, 0o020000, "char device");
        assert_eq!(null.mode & 0o7777, 0o666);
        assert_eq!(r.device(null), (1, 3));
        assert_eq!(null.blocks, 0, "no data blocks");

        let sda = &tree[&b"/dev/sda".to_vec()];
        assert_eq!(sda.mode & 0o170000, 0o060000, "block device");
        assert_eq!(r.device(sda), (8, 0));

        assert_eq!(
            tree[&b"/dev/initctl".to_vec()].mode & 0o170000,
            0o010000,
            "fifo"
        );
        assert_eq!(
            tree[&b"/dev/log".to_vec()].mode & 0o170000,
            0o140000,
            "socket"
        );
    }

    #[test]
    fn round_trips_distinct_and_fixed_timestamps() {
        let m = Metadata::new(0o644, Timestamp::from_secs(500)).with_times(
            Timestamp::from_secs(100),
            Timestamp::from_secs(200),
            Timestamp::from_secs(300),
        );
        let src = TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), m);
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let root = r.inode(2).unwrap();
        let f_ino = r
            .read_dir(&root)
            .unwrap()
            .iter()
            .find(|e| e.name == b"f")
            .unwrap()
            .inode;
        let f = r.inode(f_ino).unwrap();
        assert_eq!(f.atime, Timestamp::from_secs(100));
        assert_eq!(f.ctime, Timestamp::from_secs(200));
        assert_eq!(f.mtime, Timestamp::from_secs(300));
        assert_eq!(
            f.crtime,
            Timestamp::from_secs(300),
            "crtime derives from mtime"
        );

        // The fixed-time knob overrides every entry time.
        let mut fixed = opts();
        fixed.fixed_time = Some(Timestamp::from_secs(42));
        let src = TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), m);
        let image = format(src, 64 * MIB, fixed).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let root = r.inode(2).unwrap();
        let f_ino = r
            .read_dir(&root)
            .unwrap()
            .iter()
            .find(|e| e.name == b"f")
            .unwrap()
            .inode;
        let f = r.inode(f_ino).unwrap();
        assert_eq!(f.atime, Timestamp::from_secs(42));
        assert_eq!(f.mtime, Timestamp::from_secs(42));
        assert_eq!(f.crtime, Timestamp::from_secs(42));
    }

    #[test]
    fn an_inode_without_the_creation_field_reads_as_no_birth_time() {
        let born = Timestamp::from_secs(1_600_000_000);
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let file = |meta| TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), meta);
        let read = |inode_size: u16, meta| {
            let mut o = opts();
            o.feature.inode_size = inode_size;
            let image = format(file(meta), 64 * MIB, o).unwrap();
            let mut r = Reader::open(std::io::Cursor::new(image.into_bytes())).unwrap();
            let (_, inode) = r.lookup(b"/f").unwrap();
            let stated = FsTree::stat(&mut r, &inode, &Synthesis::default())
                .unwrap()
                .meta;
            assert_eq!(stated, r.metadata(&inode), "the one projection");
            (r, inode, stated.btime)
        };
        // A larger inode holds the stated birth time, and the modification time where none is.
        assert_eq!(read(256, m.with_birth_time(born)).2, Some(born));
        assert_eq!(read(256, m).2, Some(m.mtime));
        // A 128-byte inode ends before the field, so a read finds none.
        let (_, _, none) = read(128, m);
        assert_eq!(none, None);
        // Nor where an inode of a larger table declares an extra area short of it, as a
        // foreign tool may.
        let (r, mut inode, _) = read(256, m);
        inode.extra_isize = 0;
        assert_eq!(r.metadata(&inode).btime, None);
    }

    #[test]
    fn the_fixed_time_clamp_reaches_the_reserved_structural_inodes() {
        // The clamp forces every inode's four times, including the reserved structural
        // inodes the materializer builds rather than the model — resize (7), journal
        // (8), and orphan (12). Unset, those inodes take the format time; set, they take
        // the clamp. (Teeth: an inode the clamp does not reach takes the format time.)
        let format_time = Timestamp::from_secs(1_700_000_000);
        let clamp = Timestamp::from_secs(42);
        assert_ne!(
            clamp, format_time,
            "the clamp must differ from the format time"
        );

        let mut fixed = opts();
        fixed.fixed_time = Some(clamp);
        let image = format(TreeBuilder::new(), 64 * MIB, fixed).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        for ino in [7u32, 8, 12] {
            let s = r.inode(ino).unwrap();
            assert_eq!(
                (s.atime, s.ctime, s.mtime, s.crtime),
                (clamp, clamp, clamp, clamp),
                "inode {ino}'s times honor the clamp, not the format time"
            );
        }

        // Unset, the same structural inodes carry the format time.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        for ino in [7u32, 8, 12] {
            assert_eq!(
                r.inode(ino).unwrap().mtime,
                format_time,
                "inode {ino} takes the format time when the clamp is unset"
            );
        }
    }

    #[test]
    fn verifies_metadata_checksums_and_detects_corruption() {
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/etc".to_vec(), m(0o755))
            .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
            .file(b"/big".to_vec(), vec![0x42; 20_000], m(0o600));
        // A multi-group image so descriptors and backups are exercised.
        let bytes = format(src, 512 * MIB, opts()).unwrap().into_bytes();

        // A well-formed image passes its own checksum oracle.
        Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .verify_checksums()
            .unwrap();

        // Corrupting a superblock field the checksum covers is caught.
        let mut corrupt = bytes.clone();
        corrupt[1024 + 0x30] ^= 0xff; // s_wtime
        assert!(matches!(
            leniently(&corrupt).verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "superblock",
                ..
            })
        ));
        // And a strict open is the read that loads it.
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&corrupt)),
            Err(ReadError::ChecksumMismatch {
                object: "superblock",
                ..
            })
        ));

        // Corrupting the root inode is caught, located by number.
        let root_off = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.group_descriptor(0).unwrap().inode_table as usize * 4096 + 256
        };
        let mut corrupt = bytes.clone();
        corrupt[root_off] ^= 0xff; // a byte of root inode's mode
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&corrupt))
                .unwrap()
                .verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "inode",
                index: 2,
                ..
            })
        ));

        // Corrupting a group descriptor is caught and located by group. Group 1's
        // free-block count is a field the descriptor checksum covers and nothing else
        // reads before the descriptors are verified, so the descriptor's own oracle is
        // what fires. The descriptor table follows the superblock's block at 4 KiB
        // blocks, and `desc_size` is 64 bytes under `64bit`.
        let desc_size = {
            let r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.superblock().desc_size as usize
        };
        assert_eq!(desc_size, 64, "the default feature set sets 64bit");
        let mut corrupt = bytes.clone();
        corrupt[4096 + desc_size + 0x0c] ^= 0xff; // group 1's bg_free_blocks_count_lo
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&corrupt))
                .unwrap()
                .verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "group descriptor",
                index: 1,
                ..
            })
        ));
    }

    #[test]
    fn an_inode_its_bitmap_marks_free_is_held_to_no_checksum() {
        // An inode in use is held to its checksum as it is read; one its group's bitmap marks
        // free is not, whatever its bytes hold, as the pinned `e2fsck` passes it.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let image = format(src, 16 * MIB, opts()).unwrap().into_bytes();
        let used = leniently(&image).lookup(b"/f").unwrap().0;
        let free = used + 10;
        for (number, held) in [(used, true), (free, false)] {
            let mut bytes = image.clone();
            let at = inode_offset(&bytes, number);
            bytes[at..at + 2].copy_from_slice(&0o100_644u16.to_le_bytes());
            bytes[at + 0x10] ^= 0x01;
            let read = Reader::open(std::io::Cursor::new(&bytes))
                .unwrap()
                .inode(number);
            assert_eq!(
                matches!(
                    read,
                    Err(ReadError::ChecksumMismatch {
                        object: "inode",
                        ..
                    })
                ),
                held,
                "inode {number}: {read:?}"
            );
        }
    }

    #[test]
    fn verifies_bitmap_directory_and_xattr_checksums() {
        // Beyond the superblock, descriptors, and inodes, the oracle covers bitmaps,
        // directory-block tails, and the external attribute block. Each category must
        // stay clean on a well-formed image and fire when its own bytes are corrupted.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/etc".to_vec(), m(0o755))
            .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
            // A 400-byte value cannot fit inline, so it spills to an external block.
            .file(b"/etc/big".to_vec(), b"x".to_vec(), m(0o644))
            .xattr(b"user.big".to_vec(), vec![0xcd; 400]);
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        // Clean: neither the strict oracle nor the lenient scan finds anything.
        {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.verify_checksums()
                .expect("a well-formed image verifies clean");
            let report = r.scan();
            assert!(
                report.anomalies().is_empty(),
                "a clean image scans clean, got {:?}",
                report.anomalies()
            );
        }

        // Locate group 0's block bitmap, the root's first directory block, and the
        // external attribute block of /etc/big.
        let (bitmap_block, dir_block, xattr_block) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let bitmap_block = r.group_descriptor(0).unwrap().block_bitmap;
            let root = r.inode(2).unwrap();
            let dir_block = r.extent_leaves(&root).unwrap()[0].start;
            // /etc/big is the file carrying the external attribute block.
            let mut xattr_block = 0u64;
            for e in r.walk().unwrap() {
                if e.path == b"/etc/big" {
                    xattr_block = e.inode.file_acl;
                }
            }
            assert_ne!(xattr_block, 0, "the file has an external attribute block");
            (bitmap_block, dir_block, xattr_block)
        };
        let bs = 4096u64;
        let corrupt_at = |block: u64, within: u64| {
            let mut c = bytes.clone();
            c[(block * bs + within) as usize] ^= 0xff;
            c
        };

        // A block-bitmap byte the descriptor's checksum covers.
        let c = corrupt_at(bitmap_block, 0);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(matches!(
            r.verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "block bitmap",
                ..
            })
        ));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Bitmap),
            "scan reports a Bitmap anomaly"
        );

        // A directory-block byte inside the region the tail checksum covers.
        let c = corrupt_at(dir_block, 40);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(matches!(
            r.verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "directory block",
                ..
            })
        ));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Directory),
            "scan reports a Directory anomaly"
        );

        // A byte of the external attribute block, which its h_checksum covers.
        let c = corrupt_at(xattr_block, 32);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(matches!(
            r.verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "xattr block",
                ..
            })
        ));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Xattr),
            "scan reports an Xattr anomaly"
        );
    }

    /// An image holding `/bigdir`, a hash-indexed directory deep enough for an interior level.
    ///
    /// 800 entries with 200-byte names pack four to a 1024-byte leaf, filling roughly 200 leaf
    /// blocks — past the 123 a single 1024-byte root indexes, so the writer grows an interior
    /// level between the root and the leaves.
    fn two_level_directory() -> Vec<u8> {
        let time = Timestamp::from_secs(1_700_000_000);
        let mut o = opts();
        o.feature.block_size = 1024;
        o.grow = GrowReservation::None;
        let mut src = TreeBuilder::new().directory(b"/bigdir".to_vec(), Metadata::new(0o755, time));
        for i in 0..800u32 {
            src = src.file(big_entry(i), Vec::new(), Metadata::new(0o644, time));
        }
        format(src, 64 * MIB, o).unwrap().into_bytes()
    }

    /// The path of entry `i` of [`two_level_directory`]'s `/bigdir`: a 200-byte name.
    fn big_entry(i: u32) -> Vec<u8> {
        let mut name = format!("/bigdir/entry-{i:04}").into_bytes();
        name.resize(b"/bigdir/".len() + 200, b'x');
        name
    }

    #[test]
    fn a_name_in_an_indexed_directory_is_found_through_its_index() {
        let (source, reads) = Counting::new(two_level_directory());
        let mut r = Reader::open(source).unwrap();
        let (number, dir) = r.lookup(b"/bigdir").unwrap();
        let listed = r.read_dir(&dir).unwrap();
        assert_eq!(
            listed.len(),
            802,
            "800 entries and the two every directory has"
        );
        for entry in listed.iter().filter(|e| e.name != b"." && e.name != b"..") {
            assert_eq!(
                r.find_in(&dir, &entry.name).unwrap(),
                Indexed::Found(entry.inode, entry.file_type),
                "{}",
                String::from_utf8_lossy(&entry.name)
            );
        }
        // A name the directory does not hold, and one that differs from a held one in its
        // last byte, are absent through the index as they are in the listing.
        let held = &big_entry(417)[b"/bigdir/".len()..];
        let mut near = held.to_vec();
        *near.last_mut().unwrap() = b'y';
        for absent in [&b"entry-9999"[..], &near] {
            assert_eq!(r.find_in(&dir, absent).unwrap(), Indexed::Absent);
        }

        // Through the index, one name costs the root, one interior node, and one leaf of a
        // directory over two hundred blocks long.
        reads.borrow_mut().clear();
        assert!(matches!(
            r.find_indexed(number, &dir, held).unwrap(),
            Indexed::Found(..)
        ));
        let read = reads.borrow().len();
        assert!(
            read <= 3,
            "one lookup read {read} blocks: {:?}",
            reads.borrow()
        );
    }

    #[test]
    fn a_run_of_names_sharing_a_hash_is_followed_across_the_leaves_it_spans() {
        // Twelve 200-byte names whose half-MD4 major hash under this seed is one value, found
        // by search: three leaves' worth at a 1 KiB block, so the run is split and the entries
        // after its first leaf carry the hash with the continued bit set. Each is found
        // through the index, which takes following the continuation from the first leaf.
        const RUN: [&str; 12] = [
            "00000000", "000yur3r", "00ikgk6p", "038nnvs7", "04fj9czy", "06o4c9mm", "08fmpxko",
            "0cfkev4t", "0dcul5zd", "0di2m3ht", "0e8lvhi2", "0fzu2fjy",
        ];
        let seed = *b"ferrosys-htree\0\0";
        let name = |suffix: &str| {
            let mut name = b"run-".to_vec();
            name.resize(192, b'x');
            name.extend_from_slice(suffix.as_bytes());
            name
        };
        let time = Timestamp::from_secs(1_700_000_000);
        let mut o = opts();
        o.feature.block_size = 1024;
        o.grow = GrowReservation::None;
        o.hash_seed = seed;
        o.hash_signedness = crate::hash::HashSignedness::Signed;
        let mut src = TreeBuilder::new().directory(b"/run".to_vec(), Metadata::new(0o755, time));
        for suffix in RUN {
            let mut path = b"/run/".to_vec();
            path.extend_from_slice(&name(suffix));
            src = src.file(path, Vec::new(), Metadata::new(0o644, time));
        }
        let bytes = format(src, 64 * MIB, o).unwrap().into_bytes();

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, dir) = r.lookup(b"/run").unwrap();
        let index = r
            .index_of(&dir)
            .unwrap()
            .expect("an index this reader follows");
        let root = read_dx_entries(&index.root, DX_ROOT_COUNT_OFFSET).unwrap();
        let continued = root[1..]
            .iter()
            .filter(|e| e.hash & DX_HASH_CONTINUED != 0)
            .count();
        assert!(
            continued >= 2,
            "the run was not split across leaves: {root:?}"
        );
        let major = crate::hash::dir_hash(
            &name(RUN[0]),
            crate::hash::HashVersion::HalfMd4,
            crate::hash::HashSignedness::Signed,
            &seed,
        )
        .major;
        assert_eq!(major, 0xe464_36ac, "the run's hash under this seed");

        let listed = r.read_dir(&dir).unwrap();
        for suffix in RUN {
            let want = listed
                .iter()
                .find(|e| e.name == name(suffix))
                .expect("listed");
            assert_eq!(
                r.find_in(&dir, &name(suffix)).unwrap(),
                Indexed::Found(want.inode, want.file_type),
                "{suffix}"
            );
        }
        // A name of the same shape that is not in the run is absent, after the run's leaves.
        assert_eq!(r.find_in(&dir, &name("zzzzzzzz")).unwrap(), Indexed::Absent);
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
    }

    #[test]
    fn a_name_at_the_end_of_the_hash_space_is_found_under_either_reading_of_it() {
        // Two names whose half-MD4 major hash under this seed is the end of the hash space,
        // which this crate moves down one step and a writer that does not move it leaves. Forty
        // others fill ten leaves of four, so the two sort last into a leaf of their own, and
        // its index entry carries the moved value. Rewritten to the unmoved one, it is the
        // index such a writer builds; the names are found and the scan holds them placed.
        let seed = *b"ferrosys-htree\0\0";
        let end_name = |suffix: &str| {
            let mut name = b"eos-".to_vec();
            name.resize(192, b'x');
            name.extend_from_slice(suffix.as_bytes());
            name
        };
        let ends = [end_name("001x3k0e"), end_name("0fyrqufv")];
        let time = Timestamp::from_secs(1_700_000_000);
        let mut o = opts_no_csum();
        o.feature.block_size = 1024;
        o.grow = GrowReservation::None;
        o.hash_seed = seed;
        o.hash_signedness = crate::hash::HashSignedness::Signed;
        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        for i in 0..40u32 {
            let mut path = format!("/d/fill-{i:04}").into_bytes();
            path.resize(b"/d/".len() + 200, b'x');
            src = src.file(path, Vec::new(), Metadata::new(0o644, time));
        }
        for name in &ends {
            let mut path = b"/d/".to_vec();
            path.extend_from_slice(name);
            src = src.file(path, Vec::new(), Metadata::new(0o644, time));
        }
        let mut bytes = format(src, 64 * MIB, o).unwrap().into_bytes();

        let root_at = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, dir) = r.lookup(b"/d").unwrap();
            let index = r
                .index_of(&dir)
                .unwrap()
                .expect("an index this reader follows");
            let root = read_dx_entries(&index.root, DX_ROOT_COUNT_OFFSET).unwrap();
            assert_eq!(
                root.len(),
                11,
                "ten leaves of four and one of two: {root:?}"
            );
            assert_eq!(
                root[10].hash, 0xFFFF_FFFC,
                "the last leaf begins at the moved value"
            );
            index.blocks[0] as usize * 1024
        };
        let at = root_at + DX_ROOT_COUNT_OFFSET + DX_ENTRY_LEN * 10;
        bytes[at..at + 4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, dir) = r.lookup(b"/d").unwrap();
        for name in &ends {
            assert!(
                matches!(r.find_in(&dir, name).unwrap(), Indexed::Found(..)),
                "{}",
                String::from_utf8_lossy(name)
            );
        }
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
    }

    /// The one interior node of [`two_level_directory`]'s index: where it begins in the
    /// image, its entries, and the block each entry's leaf is in.
    fn interior_node(bytes: &[u8]) -> (usize, Vec<DxEntry>, Vec<Vec<u8>>) {
        let mut r = Reader::open(std::io::Cursor::new(bytes)).unwrap();
        let (_, dir) = r.lookup(b"/bigdir").unwrap();
        let index = r
            .index_of(&dir)
            .unwrap()
            .expect("an index this reader follows");
        let root = read_dx_entries(&index.root, DX_ROOT_COUNT_OFFSET).unwrap();
        let node_phys = index.blocks[root[0].block as usize];
        let node = r.block(node_phys).unwrap();
        let entries = read_dx_entries(&node, DX_NODE_COUNT_OFFSET).unwrap();
        let leaves = entries
            .iter()
            .map(|entry| r.block(index.blocks[entry.block as usize]).unwrap())
            .collect();
        (node_phys as usize * 1024, entries, leaves)
    }

    /// Hold that a scan of `bytes` says `needle` of `/bigdir` once, and that the first name
    /// in `leaf` is one the listing has and a lookup through the index misses.
    fn assert_named_and_missed_through_the_index(bytes: &[u8], leaf: &[u8], needle: &str) {
        let mut r = Reader::open_with(
            std::io::Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let (dir_ino, dir) = r.lookup(b"/bigdir").unwrap();
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains(needle))
            .collect();
        assert_eq!(named.len(), 1, "{:?}", report.anomalies());
        assert_eq!(named[0].category, Category::Directory);
        assert_eq!(named[0].location.inode, Some(dir_ino));

        let (entry, _) = DirEntry::read_from(leaf, 1024).unwrap();
        assert!(
            r.read_dir(&dir)
                .unwrap()
                .iter()
                .any(|e| e.name == entry.name)
        );
        assert_eq!(r.find_in(&dir, &entry.name).unwrap(), Indexed::Absent);
    }

    #[test]
    fn a_name_its_index_does_not_lead_to_is_reported_and_missed_through_the_index() {
        // Raise the lower bound of one leaf's range to just below the next leaf's, so the
        // names that leaf holds sit below the range its entry now claims. Each is still in the
        // directory's blocks, which a listing reads, and is not where the index leads.
        let mut bytes = two_level_directory();
        let (node_at, entries, leaves) = interior_node(&bytes);
        let at = node_at + DX_NODE_COUNT_OFFSET + DX_ENTRY_LEN * 2;
        bytes[at..at + 4].copy_from_slice(&(entries[3].hash - 2).to_le_bytes());
        assert_named_and_missed_through_the_index(&bytes, &leaves[2], "does not lead to, so");
    }

    #[test]
    fn a_block_its_index_does_not_lead_to_is_reported_and_missed_through_the_index() {
        // Drop the last entry of the root's one interior node by lowering its count, the
        // second 16-bit word of the node's count-and-limit pair, so the leaf that entry led
        // to is in the directory's blocks and in no range of the index.
        let mut bytes = two_level_directory();
        let (node_at, entries, leaves) = interior_node(&bytes);
        let count = entries.len() as u16;
        let at = node_at + DX_NODE_COUNT_OFFSET + 2;
        assert_eq!(u16::from_le_bytes([bytes[at], bytes[at + 1]]), count);
        bytes[at..at + 2].copy_from_slice(&(count - 1).to_le_bytes());
        assert_named_and_missed_through_the_index(
            &bytes,
            leaves.last().unwrap(),
            "a block the index does not lead to",
        );
    }

    #[test]
    fn an_index_whose_signedness_the_superblock_does_not_record_is_read_entry_by_entry() {
        // `s_flags` is the 32-bit word at offset 0x160 of the superblock, which begins 1024
        // bytes in. With neither hash bit set the image does not say how a name's bytes
        // hash, so no name is looked up through the index and none is judged by the scan:
        // every name the listing shows is found, whatever bytes it holds.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        let mut names = Vec::new();
        for i in 0..400u32 {
            // Bytes at and above 0x80, which a signed and an unsigned hash read differently.
            let mut name = vec![0xc3, 0xa9, 0xff, 0x80];
            name.extend_from_slice(format!("-{i:04}-").as_bytes());
            name.extend_from_slice(&[0xe2, 0x82, 0xac]);
            let mut path = b"/d/".to_vec();
            path.extend_from_slice(&name);
            src = src.file(path, Vec::new(), Metadata::new(0o644, time));
            names.push(name);
        }
        let mut o = opts_no_csum();
        o.feature.block_size = 1024;
        let mut bytes = format(src, 16 * MIB, o).unwrap().into_bytes();
        {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, dir) = r.lookup(b"/d").unwrap();
            assert!(
                r.index_of(&dir).unwrap().is_some(),
                "the fixture is indexed"
            );
        }
        let flags = 1024 + 0x160;
        assert_eq!(
            u32::from_le_bytes(bytes[flags..flags + 4].try_into().unwrap()) & 3,
            crate::hash::HashSignedness::Unsigned.to_flag()
        );
        bytes[flags] &= !3;

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, dir) = r.lookup(b"/d").unwrap();
        assert!(r.index_of(&dir).unwrap().is_none());
        for name in &names {
            let mut path = b"/d/".to_vec();
            path.extend_from_slice(name);
            assert!(r.lookup(&path).is_ok(), "{name:?}");
        }
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
    }

    #[test]
    fn verifies_a_two_level_htree_with_interior_index_nodes() {
        // A hash tree deep enough to need interior index nodes has three block roles —
        // root, interior node, and leaf — each with a differently shaped checksum tail.
        // The verifier tells them apart by following the index down from the root, so a
        // whole two-level tree must verify with no false mismatch. A 1024-byte block
        // indexes at most 123 leaves at one level, so a directory spanning more than
        // that many blocks is provably two-level.
        let bytes = two_level_directory();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, dir) = r.lookup(b"/bigdir").expect("the directory is present");
        assert!(
            dir.flags.contains(InodeFlags::INDEX),
            "an 800-entry directory must be hash-indexed"
        );
        let block_count = dir.size / 1024;
        assert!(
            block_count > 124,
            "a two-level tree spans more than a one-level root's 123 leaves and its \
             root, but this directory is {block_count} blocks — the interior level \
             this test exists to exercise was never grown"
        );

        // The whole tree verifies: the root, both interior nodes, and every leaf.
        r.verify_checksums()
            .expect("a well-formed two-level htree verifies clean");
        assert!(
            r.scan().anomalies().is_empty(),
            "a clean two-level htree scans clean, got {:?}",
            r.scan().anomalies()
        );

        // And every name survives the index the checksum pass just walked past.
        let names: std::collections::BTreeSet<Vec<u8>> = r
            .read_dir(&dir)
            .expect("read_dir")
            .into_iter()
            .filter(|e| e.name != b"." && e.name != b"..")
            .map(|e| e.name)
            .collect();
        assert_eq!(names.len(), 800, "every name survives the two-level index");
    }

    #[test]
    fn an_index_block_whose_limit_cannot_place_its_tail_is_a_fault_not_a_clean_block() {
        // The fields that place an index block's checksum tail are inside what the
        // checksum covers, so a crafted `limit` that pushes the tail past the block is
        // the one corruption shape that could turn the whole block invisible to
        // verification: with the tail unplaceable there is nothing to compare, and a
        // clean answer would bless every byte of the block unread. The kernel fails
        // verification on exactly this shape, and so must this pass.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/bigdir".to_vec(), Metadata::new(0o755, time));
        for i in 0..200u32 {
            let mut name = format!("/bigdir/entry-{i:04}").into_bytes();
            name.resize(b"/bigdir/".len() + 100, b'x');
            src = src.file(name, Vec::new(), Metadata::new(0o644, time));
        }
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let root_off = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, dir) = r.lookup(b"/bigdir").expect("the directory is present");
            assert!(
                dir.flags.contains(InodeFlags::INDEX),
                "a 200-entry directory must be hash-indexed"
            );
            r.verify_checksums().expect("clean before the edit");
            let bs = 1024usize << r.superblock().log_block_size;
            usize::try_from(r.extent_leaves(&dir).unwrap()[0].start).unwrap() * bs
        };

        // The root's stored capacity. 0xffff places the tail far past the block, so the
        // verifier that trusted it would find nothing to compare and wave the block
        // through — with every other byte of the block free to differ.
        put_u16(&mut bytes[root_off..], DX_ROOT_COUNT_OFFSET, 0xffff);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let err = r
            .verify_checksums()
            .expect_err("an unplaceable tail is a fault");
        assert!(
            matches!(
                err,
                ReadError::Parse(ParseError::InvalidField {
                    structure: "DxCountLimit",
                    field: "limit",
                    ..
                })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn the_orphan_files_blocks_carry_their_magic_and_checksum() {
        // The orphan file is where the kernel records an inode it is deleting, so its
        // blocks are metadata: each closes with the orphan magic word and a checksum over
        // its entries. Both must hold on a fresh image, and corrupting either must be
        // seen — a wrong tail here would surface as corruption at the first deletion.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        let (first_block, blocks) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let ino = r.superblock().orphan_file_inum;
            assert_eq!(ino, 12, "the orphan file takes the inode past /lost+found");
            let inode = r.inode(ino).unwrap();
            assert_eq!(inode.links_count, 1);
            assert_eq!(
                inode.size,
                32 * 4096,
                "the size heuristic's floor at 64 MiB"
            );
            let leaves = r.extent_leaves(&inode).unwrap();
            (leaves[0].start, u64::from(leaves[0].len))
        };
        assert_eq!(blocks, 32, "the file maps as one contiguous run");

        // Clean: the tails verify, strictly and in the lenient scan.
        {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.verify_checksums().expect("the orphan tails verify");
            assert!(r.scan().anomalies().is_empty());
        }

        let bs = 4096u64;
        let corrupt_at = |offset: u64| {
            let mut c = bytes.clone();
            c[offset as usize] ^= 0xff;
            c
        };

        // The checksum of the last block: a per-block field, so corrupting the final one
        // proves every block is checked, not just the first.
        let last = first_block + blocks - 1;
        let c = corrupt_at((last + 1) * bs - 4);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(matches!(
            r.verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "orphan block",
                ..
            })
        ));
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Orphan),
            "scan reports an Orphan anomaly"
        );

        // The magic word: a block that has lost it is not an orphan block at all.
        let c = corrupt_at((first_block + 1) * bs - 8);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(matches!(
            r.verify_checksums(),
            Err(ReadError::BadOrphanFile)
        ));

        // A superblock claiming the feature but naming no inode for the file is
        // malformed, not an empty orphan list: `s_orphan_file_inum` is at 0x280.
        let mut c = bytes.clone();
        c[1024 + 0x280..1024 + 0x284].copy_from_slice(&0u32.to_le_bytes());
        reseal_superblock(&mut c);
        let mut r = Reader::open(std::io::Cursor::new(&c)).unwrap();
        assert!(
            r.scan()
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Orphan),
            "a feature with no file behind it is an Orphan anomaly"
        );
    }

    #[test]
    fn a_scan_is_bounded_by_the_bytes_that_exist_not_the_claimed_block_count() {
        // A superblock claiming far more blocks than the source holds implies groups the
        // source does not reach. Every one of them has no bitmap block to read, so each
        // would record one "unreadable bitmap" anomaly — hundreds of thousands of them, an
        // allocation driven by a count a few bit-flips can set rather than by the bytes
        // that exist. Both of the scan's group loops are capped at the groups the source
        // can hold, so the work and the report stay proportional to the image.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        let sb = SuperBlock::read_from(&bytes[1024..2048]).expect("the superblock");

        // A count past what any inode total can describe is refused before a scan is
        // asked for: `2^64 - 1` blocks is more groups than a 32-bit inode total covers.
        // s_blocks_count_lo is at superblock offset 0x04 and _hi at 0x150.
        let mut refused = bytes.clone();
        crate::ondisk::put_u32(&mut refused[1024 + 0x04..], 0, 0xffff_ffff);
        crate::ondisk::put_u32(&mut refused[1024 + 0x150..], 0, 0xffff_ffff);
        assert!(matches!(
            Reader::open_with(
                std::io::Cursor::new(&refused),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .err(),
            Some(ReadError::Parse(ParseError::InvalidField {
                field: "s_inodes_count",
                ..
            }))
        ));

        // The largest count a consistent inode total describes, with that total beside it:
        // the most groups whose inodes a 32-bit total still counts.
        let groups = u64::from(u32::MAX / sb.inodes_per_group);
        let blocks = groups * u64::from(sb.blocks_per_group);
        let mut corrupt = bytes.clone();
        crate::ondisk::put_u32(&mut corrupt[1024 + 0x04..], 0, blocks as u32);
        crate::ondisk::put_u32(&mut corrupt[1024 + 0x150..], 0, (blocks >> 32) as u32);
        crate::ondisk::put_u32(
            &mut corrupt[1024..],
            0,
            (groups * u64::from(sb.inodes_per_group)) as u32,
        );
        let mut r = Reader::open_with(
            std::io::Cursor::new(&corrupt),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        // The groups the scan reaches are the ones whose structures the source's own blocks
        // can hold, so the report is a few hundred checksum findings over those — where the
        // claimed count would be several for each of half a million groups, cut off at the
        // findings limit. The bound is loose on purpose: what it rules out is a report whose
        // length tracks the claimed group count.
        assert!(
            report.anomalies().len() < 1024 && !report.is_truncated(),
            "the scan reported {} anomalies for a 64 MiB image claiming {groups} groups — it \
             is walking the claimed group count, not the source",
            report.anomalies().len()
        );
        // A regression surfaces as this test never returning rather than as a failed
        // assertion: the loop it guards runs four billion times and grows the report as
        // it goes. That is the shape of the fault, so it is the shape of the failure.
    }

    #[test]
    fn verify_checksums_ignores_a_hostile_free_inode_count() {
        // In-use inodes are enumerated from the bitmaps, not from
        // `inodes_count - free_inodes_count`, so a free count set above the inode count
        // — a value that would once have underflowed a subtraction — neither panics nor
        // steers the enumeration.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        let mut corrupt = bytes.clone();
        // s_free_inodes_count is at superblock offset 0x10; set it above s_inodes_count.
        crate::ondisk::put_u32(&mut corrupt[1024 + 0x10..], 0, 0xffff_ffff);
        reseal_superblock(&mut corrupt);
        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        // It returns (an error or Ok), never panics.
        let _ = r.verify_checksums();
        let _ = r.scan();
    }

    #[test]
    fn open_rejects_a_bad_superblock() {
        let mut bytes = vec![0u8; 4096 * 16];
        // No magic anywhere.
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&bytes)),
            Err(ReadError::Parse(ParseError::BadMagic { .. }))
        ));
        // Truncated image.
        bytes.truncate(512);
        assert!(Reader::open(std::io::Cursor::new(&bytes)).is_err());
    }

    #[test]
    fn multi_group_image_round_trips() {
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(
            b"/f".to_vec(),
            b"multi-group".to_vec(),
            Metadata::new(0o644, time),
        );
        let image = format(src, 512 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        assert_eq!(r.superblock().blocks_count, 131072);
        // Descriptors for the backup groups read back with the flex placements.
        let g3 = r.group_descriptor(3).unwrap();
        assert_eq!(g3.block_bitmap, 8);
        assert_eq!(g3.inode_table, 1549);
        let root = r.inode(2).unwrap();
        let f = r
            .read_dir(&root)
            .unwrap()
            .iter()
            .find(|e| e.name == b"f")
            .unwrap()
            .inode;
        let f_inode = r.inode(f).unwrap();
        assert_eq!(r.read_data(&f_inode).unwrap(), b"multi-group");
    }

    #[test]
    fn a_filesystem_longer_than_its_region_is_found_short_and_one_inside_it_is_not() {
        // A 32 MiB filesystem a mebibyte into a disk, and a neighbour's bytes after it.
        const BASE: u64 = MIB;
        let image = format(TreeBuilder::new(), 32 * MIB, opts()).unwrap();
        let len = image.as_bytes().len() as u64;
        let mut disk = vec![0x9au8; BASE as usize];
        disk.extend_from_slice(image.as_bytes());
        disk.extend(vec![0xee; MIB as usize]);

        let scan = |len: Option<u64>| {
            let mut options = OpenOptions::new().base(BASE).policy(ReadPolicy::Lenient);
            options.common.len = len;
            let mut r = Reader::open_with(std::io::Cursor::new(&disk), &options).expect("open");
            let blocks = r.superblock().blocks_count;
            let block_size = u64::from(r.feature().block_size);
            (r.scan(), blocks, block_size)
        };
        // In a partition of 16 MiB, the filesystem records blocks its source does not hold.
        // Nothing the fresh filesystem refers to lies past the partition, so this one finding
        // is the only thing that says so.
        let (report, blocks, block_size) = scan(Some(16 * MIB));
        let short = ReadError::SourceTooShort {
            blocks,
            held: 16 * MIB / block_size,
        }
        .anomaly();
        assert_eq!(short.severity, Severity::Structural);
        assert_eq!(report.anomalies(), [short]);
        // The partition that holds it whole, and the disk with no partition named: clean.
        for len in [Some(len), None] {
            let (report, _, _) = scan(len);
            assert!(report.is_clean(), "{len:?}: {:?}", report.anomalies());
        }
    }

    #[test]
    fn opens_a_filesystem_at_an_arbitrary_offset() {
        // A filesystem embedded past a leading gap — a partition inside a whole-disk
        // image — reads back identically to a bare one.
        let time = Timestamp::from_secs(1);
        let src = TreeBuilder::new().file(
            b"/hi".to_vec(),
            b"there".to_vec(),
            Metadata::new(0o644, time),
        );
        let image = format(src, 64 * MIB, opts()).unwrap();

        let base = 1_048_576u64; // a 1 MiB partition gap ahead of the filesystem
        let mut padded = vec![0x9au8; base as usize];
        padded.extend_from_slice(image.as_bytes());

        let mut r = Reader::open_with(
            std::io::Cursor::new(&padded),
            &OpenOptions::new().base(base),
        )
        .unwrap();
        assert_eq!(r.policy(), ReadPolicy::Strict);
        let root = r.inode(2).unwrap();
        let names: Vec<_> = r
            .read_dir(&root)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&b"hi".to_vec()));
        let hi = r
            .walk()
            .unwrap()
            .into_iter()
            .find(|e| e.path == b"/hi")
            .unwrap()
            .inode;
        assert_eq!(r.read_data(&hi).unwrap(), b"there");

        // Opening the same buffer at offset zero lands in the gap and is rejected.
        assert!(Reader::open(std::io::Cursor::new(&padded)).is_err());
    }

    #[test]
    fn open_with_refuses_a_base_that_overflows_the_superblock_position() {
        // A `base` near the top of the range leaves no room for the superblock 1024 bytes
        // in. The sum is refused as out of range rather than wrapping to a small seek that
        // would read a non-superblock and mislabel the image.
        let src = std::io::Cursor::new(vec![0u8; 4096]);
        // `Reader` is not `Debug`, so the `Result` is matched rather than unwrapped.
        assert!(matches!(
            Reader::open_with(src, &OpenOptions::new().base(u64::MAX).policy(ReadPolicy::Lenient)),
            Err(ReadError::OutOfRange {
                what: "bytes",
                index
            }) if index == u64::MAX
        ));
    }

    #[test]
    fn errors_classify_as_typed_anomalies() {
        // A missing inode cannot be parsed further: structural, located by number.
        let a = ReadError::NoSuchInode { inode: 7 }.anomaly();
        assert_eq!(a.severity, Severity::Structural);
        assert_eq!(a.category, Category::Inode);
        assert_eq!(a.location.inode, Some(7));

        // A checksum mismatch parses but is self-inconsistent: integrity.
        let cm = ReadError::ChecksumMismatch {
            object: "inode",
            index: 2,
            stored: 1,
            computed: 2,
        }
        .anomaly();
        assert_eq!(cm.severity, Severity::Integrity);
        assert_eq!(cm.category, Category::Inode);
        assert_eq!(cm.location.inode, Some(2));

        // An out-of-range block reference is structural, located by block. With no
        // call-site context an ownerless block reference names no subsystem, so it falls
        // to the structural catch-all; the scan supplies the real owner — the extent
        // tree or the inode — when it walks a mapping (see
        // scan_files_an_out_of_range_extent_against_the_extent_tree).
        let oor = ReadError::OutOfRange {
            what: "block",
            index: 99,
        }
        .anomaly();
        assert_eq!(oor.severity, Severity::Structural);
        assert_eq!(oor.category, Category::Superblock);
        assert_eq!(oor.location.block, Some(99));

        // A state a driver left behind is the format recording it: cosmetic, so a strict
        // read carries on, and filed against the superblock that holds it.
        for state in [ReadError::NotCleanlyUnmounted, ReadError::ErrorsDetected] {
            let a = state.anomaly();
            assert_eq!(a.severity, Severity::Cosmetic, "{state:?}");
            assert_eq!(a.category, Category::Superblock, "{state:?}");
        }

        // The strict policy is fatal at conformance and above, and is the default.
        assert!(ReadPolicy::Strict.is_fatal(Severity::Structural));
        assert!(ReadPolicy::Strict.is_fatal(Severity::Integrity));
        assert!(ReadPolicy::Strict.is_fatal(Severity::Conformance));
        assert!(!ReadPolicy::Strict.is_fatal(Severity::Cosmetic));
        assert_eq!(ReadPolicy::default(), ReadPolicy::Strict);
    }

    #[test]
    fn the_state_word_is_read_as_the_last_driver_left_it() {
        // The documented bits of `s_state`, in every combination: clean, errors found, and
        // orphans being recovered, which records a step of a mount rather than how one ended
        // and is reported as nothing.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let image = format(src, 8 * MIB, opts()).unwrap().into_bytes();
        for (state, expected) in [
            (STATE_CLEAN, vec![]),
            (0, vec![ReadError::NotCleanlyUnmounted]),
            (STATE_CLEAN | STATE_ERRORS, vec![ReadError::ErrorsDetected]),
            (
                STATE_ERRORS,
                vec![ReadError::NotCleanlyUnmounted, ReadError::ErrorsDetected],
            ),
            (STATE_CLEAN | 0x0004, vec![]),
            (0x0004, vec![ReadError::NotCleanlyUnmounted]),
        ] {
            let mut bytes = image.clone();
            put_u16(&mut bytes, 1024 + 0x3a, state);
            let sum = superblock_checksum(&bytes[1024..2048]);
            bytes[1024 + 0x3fc..1024 + 0x400].copy_from_slice(&sum.to_le_bytes());
            let mut r = Reader::open(std::io::Cursor::new(bytes.as_slice()))
                .unwrap_or_else(|e| panic!("state {state:#x}: a strict open: {e}"));
            assert_eq!(r.state_on_disk(), state);
            let expected: Vec<Anomaly> = expected.iter().map(ReadError::anomaly).collect();
            assert_eq!(r.scan().anomalies(), expected, "state {state:#x}");
        }
    }

    #[test]
    fn lenient_policy_is_fatal_at_nothing() {
        for sev in [
            Severity::Cosmetic,
            Severity::Conformance,
            Severity::Integrity,
            Severity::Structural,
        ] {
            assert!(!ReadPolicy::Lenient.is_fatal(sev), "{sev:?} under lenient");
        }
        // Strict still draws the line at conformance-and-above, and is the default.
        assert!(ReadPolicy::Strict.is_fatal(Severity::Structural));
        assert!(!ReadPolicy::Strict.is_fatal(Severity::Cosmetic));
        assert_eq!(ReadPolicy::default(), ReadPolicy::Strict);
    }

    #[test]
    fn scans_a_clean_multigroup_image_as_clean() {
        // A populated, multi-group image scans with no anomaly, so no policy finds it
        // fatal. This exercises the whole walk — superblock, every descriptor, every
        // in-use inode and its extent tree, including the journal inode.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/etc".to_vec(), m(0o755))
            .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
            .file(b"/big".to_vec(), vec![0x42; 200_000], m(0o600));
        let image = format(src, 512 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let report = r.scan();
        assert!(
            report.is_clean(),
            "unexpected anomalies: {:?}",
            report.anomalies()
        );
        assert_eq!(report.worst_severity(), None);
        assert!(!report.has_fatal(ReadPolicy::Strict));
        assert!(!report.has_fatal(ReadPolicy::Lenient));
        assert_eq!(report.to_report().to_table(), "no findings\n");
        assert!(!report.is_truncated());
        assert_eq!(
            report.to_report().to_json(),
            "{\"schema\":4,\"clean\":true,\"count\":0,\"truncated\":false,\"bad_ranges_unasked\":false,\"findings\":[],\
             \"source_failures\":[]}"
        );
    }

    /// A feature profile with the metadata checksums turned off, so a test that edits a
    /// superblock or descriptor field is not also reporting the checksum it invalidated.
    /// The seed serves the checksums, so it comes off with them.
    fn opts_no_csum() -> FormatOptions {
        let mut o = opts();
        o.feature = FeatureSet::DEFAULT
            .with_feature("metadata_csum", false)
            .expect("a known name")
            .with_feature("metadata_csum_seed", false)
            .expect("a known name");
        assert_eq!(o.feature.validate(), Ok(()));
        o
    }

    /// The defaults of an ext2 filesystem, whose files are all mapped by block maps.
    fn opts_ext2() -> FormatOptions {
        let mut o = opts();
        o.feature = FeatureSet::EXT2;
        o.grow = GrowReservation::None;
        o
    }

    #[test]
    fn refuses_an_unsupported_incompat_feature_and_reports_it() {
        // The `incompat` word is the one an implementation must refuse when it does not
        // recognize a bit: an unknown extension, or one ext4 defines and this reader does not
        // follow, such as `dirdata`. A strict open refuses; a lenient scan reports it as
        // a structural anomaly against the superblock.
        let clean = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        // The unmodified default profile is entirely supported, so a strict open accepts
        // it — the refusal below fires on the injected bit, not the profile at large.
        assert!(Reader::open(std::io::Cursor::new(&clean)).is_ok());

        // The `incompat` word is a little-endian u32 at superblock offset 0x60, and the
        // superblock begins 1024 bytes into the image.
        let incompat = 1024 + 0x60;
        for (name, byte, mask, want) in [
            ("dirdata", 1, 0x10u8, 0x1000u32),
            ("unknown high bit", 3, 0x80u8, 0x8000_0000u32),
        ] {
            let mut bytes = clean.clone();
            bytes[incompat + byte] |= mask;

            assert_eq!(
                Reader::open(std::io::Cursor::new(&bytes)).err(),
                Some(ReadError::UnsupportedIncompat { bits: want }),
                "a strict open refuses {name}",
            );

            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap_or_else(|_| panic!("a lenient open accepts {name}"));
            let report = r.scan();
            let found = report
                .anomalies()
                .iter()
                .find(|a| a.category == Category::Superblock && a.severity == Severity::Structural);
            let found = found.unwrap_or_else(|| {
                panic!("scan reports {name} as a structural superblock anomaly: {report:?}")
            });
            assert!(
                found.detail.contains(name) || found.detail.contains("0x80000000"),
                "the anomaly names the feature it found: {}",
                found.detail
            );
            assert!(report.has_fatal(ReadPolicy::Strict));
        }
    }

    #[test]
    fn flags_an_extent_flagged_inode_without_the_extent_feature() {
        // An inode carrying the extent-format flag on a filesystem whose superblock does
        // not enable the extent feature is the incoherence `e2fsck` faults. The mapping
        // mode was chosen by the inode flag alone, so the disagreement went unreported;
        // it is a structural anomaly now. Checksums are off so the edit does not also
        // trip the superblock's own checksum.
        let src = TreeBuilder::new().file(
            b"/hello".to_vec(),
            b"world\n".to_vec(),
            Metadata::new(0o644, Timestamp::from_secs(1_700_000_000)),
        );
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        // Clear the extent bit (0x40) in the `incompat` word while the inodes keep their
        // extent-format flag, so the two now disagree.
        bytes[1024 + 0x60] &= !0x40;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert!(!r.feature().has_extents());
        let report = r.scan();

        let flagged: Vec<u32> = report
            .anomalies()
            .iter()
            .filter(|a| {
                a.category == Category::Inode
                    && a.severity == Severity::Structural
                    && a.detail.contains("extent format")
            })
            .filter_map(|a| a.location.inode)
            .collect();
        // The root directory and the file are both extent-mapped, so both are flagged;
        // the block-mapped resize inode is not.
        assert!(
            flagged.contains(&ROOT_INO),
            "the root inode is flagged: {report:?}"
        );
        assert!(
            flagged.len() >= 2,
            "every extent-mapped inode is flagged: {flagged:?}"
        );
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    /// Overwrite inode `number` with an extent-mapped inode of `mode` whose inline tree
    /// names `runs` runs of `len` blocks, every one of them mapping the same physical
    /// blocks from `start`, under a declared size of `size` bytes.
    ///
    /// This is the shape a crafted image takes to make one inode's mapping claim far more
    /// than the image holds: 256 bytes of inode naming the same blocks over and over, at
    /// logical offsets a size field says are all in use. Nothing is added to the image —
    /// the blocks it names are blocks that were already there.
    fn craft_extent_inode(
        bytes: &mut [u8],
        number: u32,
        mode: u16,
        runs: u32,
        len: u16,
        start: u64,
        size: u64,
    ) {
        use crate::ondisk::{EXTENT_ENTRY_SIZE, ExtentHeader, ExtentLeaf};

        let mut inode = Inode::empty(256);
        inode.mode = mode;
        inode.links_count = 1;
        inode.flags = InodeFlags::EXTENTS;
        inode.size = size;
        let header = ExtentHeader {
            entries: runs as u16,
            max: runs as u16,
            depth: 0,
            generation: 0,
        };
        inode.block[..EXTENT_ENTRY_SIZE].copy_from_slice(&header.to_bytes());
        for r in 0..runs {
            let leaf = ExtentLeaf {
                block: r * u32::from(len),
                len,
                start,
                initialized: true,
            };
            let off = EXTENT_ENTRY_SIZE * (1 + r as usize);
            inode.block[off..off + EXTENT_ENTRY_SIZE]
                .copy_from_slice(&leaf.to_bytes().expect("a representable run"));
        }
        let at = inode_offset(bytes, number);
        inode
            .write_to(&mut bytes[at..at + 256], 256)
            .expect("write the crafted inode");
    }

    #[test]
    fn a_directory_mapping_one_block_many_times_is_judged_once_per_block() {
        // A directory's logical-to-physical map may name one block from many logical
        // offsets; only a crafted image does, and a scan that judged each offset
        // separately would turn 256 bytes of inode into thousands of findings, each
        // carrying an owned description. The verdict belongs to the block, so it is
        // reached once per block however many offsets name it.
        //
        // The declared size is the largest a directory's size field holds — a million
        // blocks, sixty-four times what the image has — so the map is bounded by the
        // blocks that exist rather than by that claim: a directory has no holes.
        const RUNS: u32 = 4;
        const LEN: u16 = 1000;
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        // Inode 3 is a reserved inode the bitmap already marks in use, so the scan reaches
        // it without the bitmap having to be crafted too.
        craft_extent_inode(
            &mut bytes,
            3,
            0o040755,
            RUNS,
            LEN,
            2000,
            u64::from(u32::MAX),
        );

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();

        // The blocks it names hold no directory tail, so each is one finding — and there
        // are as many findings as there are blocks, not as many as there are offsets. Their
        // records do not frame either, which a listing refuses at the first of them, and
        // that is one finding for the whole directory rather than one per block.
        let directory: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.category == Category::Directory && a.location.inode == Some(3))
            .collect();
        let per_block = directory
            .iter()
            .filter(|a| a.location.block.is_some())
            .count();
        assert_eq!(
            per_block,
            LEN as usize,
            "one finding per block named, not per logical offset ({} offsets name {LEN} blocks)",
            RUNS as usize * LEN as usize
        );
        assert_eq!(
            directory.len() - per_block,
            1,
            "and one for the directory's framing: {:?}",
            directory
                .iter()
                .filter(|a| a.location.block.is_none())
                .collect::<Vec<_>>()
        );
        assert!(!report.is_truncated(), "this image is fully scanned");
    }

    #[test]
    fn a_listing_is_refused_of_an_inode_that_is_not_a_directory() {
        // A regular file's size is not held to the image, so read as a directory it would
        // size a map by whatever it claims.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let bytes = format(src, 16 * MIB, opts()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, mut file) = r.lookup(b"/f").unwrap();
        file.size = 1 << 44;
        assert!(matches!(
            r.read_dir(&file),
            Err(ReadError::InodeNotADirectory)
        ));
    }

    #[test]
    fn a_scan_names_a_name_held_twice_and_a_directory_named_twice() {
        // The root's block holds `/a`, `/b` and `/d`. Renaming the entry for `b` to `a`
        // leaves two entries under one name; pointing it at `/d`'s inode instead leaves one
        // directory with two names, whatever the entry's type byte still says of it. Each
        // record frames and names an inode in use.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/a".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .file(b"/b".to_vec(), b"y".to_vec(), Metadata::new(0o644, time))
            .directory(b"/d".to_vec(), Metadata::new(0o755, time));
        let pristine = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (root_block, b, d) = {
            let mut r = Reader::open(std::io::Cursor::new(&pristine)).unwrap();
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            let root = r.inode(ROOT_INO).unwrap();
            (
                r.data_blocks(&root).unwrap()[0] as usize * 4096,
                r.lookup(b"/b").unwrap().0,
                r.lookup(b"/d").unwrap().0,
            )
        };
        // The record for `b`: its inode in its first four bytes, its type in the eighth,
        // its one-byte name in the ninth.
        let at = (0..4096 - 12)
            .step_by(4)
            .map(|off| root_block + off)
            .find(|&at| {
                pristine[at..at + 4] == b.to_le_bytes()
                    && pristine[at + 6] == 1
                    && pristine[at + 8] == b'b'
            })
            .expect("the entry for b");

        let mut twice = pristine.clone();
        twice[at + 8] = b'a';
        let mut r = Reader::open(std::io::Cursor::new(&twice)).unwrap();
        let report = r.scan();
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
        let named = &report.anomalies()[0];
        assert_eq!(
            (named.severity, named.category, named.location.inode),
            (Severity::Integrity, Category::Directory, Some(ROOT_INO))
        );
        assert!(named.detail.contains("repeats a name"), "{}", named.detail);
        // A strict walk refuses the tree for the second entry, and a lenient one yields `/a`
        // once: the file the directory lists first.
        assert!(matches!(
            r.walk(),
            Err(ReadError::RepeatedName { inode }) if inode == b
        ));
        let a = Reader::open(std::io::Cursor::new(&pristine))
            .unwrap()
            .lookup(b"/a")
            .unwrap()
            .0;
        let walked = Reader::open_with(
            std::io::Cursor::new(&twice),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap()
        .walk()
        .expect("a lenient walk passes the repeat over");
        let named_a: Vec<u32> = walked
            .iter()
            .filter(|e| e.path == b"/a")
            .map(|e| e.number)
            .collect();
        assert_eq!(named_a, [a]);

        // The entry's type byte as it was, which says a regular file, and one that says the
        // directory it names.
        assert_eq!(pristine[at + 7], 1);
        for recorded in [1, 2] {
            let mut two_names = pristine.clone();
            two_names[at..at + 4].copy_from_slice(&d.to_le_bytes());
            two_names[at + 7] = recorded;
            let repeated = ReadError::RepeatedDirectory { inode: d }.to_string();
            assert!(scan_says(&two_names, &repeated), "type {recorded}");
            let mistyped = ReadError::DirEntryType { inode: d, recorded }.to_string();
            assert_eq!(scan_says(&two_names, &mistyped), recorded == 1);
            // The strict walk refuses that tree, for whichever of the two it meets first.
            let refused = Reader::open(std::io::Cursor::new(&two_names))
                .unwrap()
                .walk()
                .expect_err("a directory with two names")
                .to_string();
            let expected = if recorded == 1 { &mistyped } else { &repeated };
            assert_eq!(&refused, expected);
        }
    }

    /// Where in `bytes` the record naming `name` sits in the first block of the directory at
    /// `dir`, which the image's own map places.
    fn record_at(bytes: &[u8], dir: &[u8], name: &[u8]) -> usize {
        let mut r = Reader::open(std::io::Cursor::new(bytes)).unwrap();
        let inode = r.lookup(dir).unwrap().1;
        let block = r.data_blocks(&inode).unwrap()[0] as usize * 4096;
        let mut at = block;
        while at < block + 4096 {
            let (entry, rec_len) = DirEntry::read_from(&bytes[at..block + 4096], 4096).unwrap();
            if entry.inode != 0 && entry.name == name {
                return at;
            }
            at += rec_len;
        }
        panic!("{} is not in the block", crate::escape::printable(name));
    }

    #[test]
    fn an_entry_naming_an_inode_the_format_keeps_for_itself_is_a_fault() {
        // Inode 8 is the journal and 7 the blocks set aside to grow into: each is a regular
        // file in use, so a read that followed an entry to one would hand out the
        // filesystem's own structures as somebody's file. Inode 5 is unused and no kind of
        // file. A strict read refuses each where the entry is read, the scan names it, and a
        // lenient read leaves the entry out.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .file(b"/a".to_vec(), b"x".to_vec(), m)
            .file(b"/f".to_vec(), b"y".to_vec(), m);
        let image = format(source, 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let at = record_at(&image, b"/", b"f");
        for reserved in [5u32, 7, 8] {
            let mut bytes = image.clone();
            bytes[at..at + 4].copy_from_slice(&reserved.to_le_bytes());
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            for refused in [r.walk().map(drop), r.lookup(b"/f").map(drop)] {
                assert!(
                    matches!(refused, Err(ReadError::DirEntryReservedInode { inode }) if inode == reserved),
                    "{reserved}: {refused:?}"
                );
            }
            let fault = ReadError::DirEntryReservedInode { inode: reserved };
            assert!(scan_says(&bytes, &fault.to_string()), "{reserved}");
            assert_eq!(paths_of(&bytes), [&b"/a"[..], b"/lost+found"]);
            let mut r = leniently(&bytes);
            r.walk().unwrap();
            assert_eq!(
                r.passed_deviations().findings()[0].detail,
                fault.to_string()
            );
        }
    }

    #[test]
    fn the_first_ordinary_inode_is_one_the_filesystem_has_past_the_formats_own() {
        // The field says which inodes no entry may name. Under eleven it gives the format's own
        // away, and past the last inode it would hold no inode to being a kind of file.
        let image = format(TreeBuilder::new(), 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let count = get_u32(&image, 1024);
        for (first, opens) in [(0, false), (10, false), (11, true), (count + 1, false)] {
            let mut bytes = image.clone();
            bytes[1024 + 0x54..1024 + 0x58].copy_from_slice(&u32::to_le_bytes(first));
            let opened = Reader::open(std::io::Cursor::new(&bytes));
            assert_eq!(opened.is_ok(), opens, "s_first_ino {first}");
        }
    }

    #[test]
    fn an_entrys_type_is_held_to_its_inodes() {
        // The inode is what a read follows, so each of these reads as the file it is. What is
        // wrong is the entry: it says another type, or one the format does not define. Zero is
        // an entry that says nothing.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new().file(b"/f".to_vec(), b"y".to_vec(), m);
        let plain = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let at = record_at(&plain, b"/", b"f") + 7;
        for (recorded, sound) in [(0u8, true), (1, true), (2, false), (7, false), (253, false)] {
            let mut bytes = plain.clone();
            bytes[at] = recorded;
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let walked = r.walk();
            assert_eq!(walked.is_ok(), sound, "type {recorded}: {walked:?}");
            assert_eq!(r.scan().is_clean(), sound, "type {recorded}");
            let mut r = leniently(&bytes);
            let file = r.lookup(b"/f").unwrap().1;
            assert_eq!(r.read_data(&file).unwrap(), b"y");
            assert_eq!(r.walk().unwrap().len(), 2);
            assert_eq!(r.passed_deviations().is_empty(), sound, "type {recorded}");
        }
    }

    /// Stamp the directory block `phys` of directory `dir` in `bytes`, a block of entries, with
    /// the checksum of what it holds now, as [`reseal_inode`] does an inode.
    fn reseal_dir_leaf(bytes: &mut [u8], dir: u32, phys: u64) {
        let (seed, bs) = {
            let mut r = leniently(bytes);
            let generation = r.inode(dir).unwrap().generation;
            (
                recipe::inode_seed(&r.checksummer(), dir, generation),
                r.block_size,
            )
        };
        let at = phys as usize * bs;
        let sum = crate::crc32c::crc32c(seed, &bytes[at..at + bs - DIR_TAIL_LEN]);
        crate::ondisk::put_u32(&mut bytes[at..], bs - 4, sum);
    }

    #[test]
    fn a_lookup_holds_the_entry_it_follows_as_a_walk_does() {
        // A walk holds the inode each entry leads to to what the entry records of it, and a
        // lookup of the same name is held to the same: through a directory read entry by entry,
        // and through a hash index. A strict lookup refuses the entry, and a lenient one keeps
        // it and answers the inode.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .file(b"/f".to_vec(), b"y".to_vec(), m)
            .file(b"/g".to_vec(), b"z".to_vec(), m);
        let plain = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let typed = record_at(&plain, b"/", b"f") + 7;
        let untyped = {
            let number = leniently(&plain).lookup(b"/g").unwrap().0;
            inode_offset(&plain, number)
        };
        let cases: [(&str, &[u8], Damage<'_>); 2] = [
            ("another type", b"/f", &|b| b[typed] = 2),
            ("no type", b"/g", &|b| b[untyped..untyped + 2].fill(0)),
        ];
        for (what, path, damage) in cases {
            let mut bytes = plain.clone();
            damage(&mut bytes);
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let looked = r.lookup(path);
            assert!(
                matches!(
                    looked,
                    Err(ReadError::DirEntryType { .. } | ReadError::BadInodeType { .. })
                ),
                "{what}: {looked:?}"
            );
            let mut r = leniently(&bytes);
            r.lookup(path).expect("a lenient lookup");
            assert!(!r.passed_deviations().is_empty(), "{what}");
        }

        // Through an index.
        let mut bytes = two_level_directory();
        let name = &big_entry(417)[b"/bigdir/".len()..];
        let at = bytes
            .windows(name.len())
            .position(|w| w == name)
            .expect("the name is in the image");
        bytes[at - 1] = 2;
        let dir = leniently(&bytes).lookup(b"/bigdir").unwrap().0;
        reseal_dir_leaf(&mut bytes, dir, (at / 1024) as u64);
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, inode) = r.lookup(b"/bigdir").unwrap();
        assert!(matches!(
            r.find_indexed(dir, &inode, name).unwrap(),
            Indexed::Found(_, FileType::Dir)
        ));
        assert!(matches!(
            r.lookup(&big_entry(417)),
            Err(ReadError::DirEntryType { recorded: 2, .. })
        ));
        let mut r = leniently(&bytes);
        r.lookup(&big_entry(417)).expect("a lenient lookup");
        assert!(!r.passed_deviations().is_empty());
    }

    #[test]
    fn a_links_target_ends_where_its_size_says() {
        // A target kept in the inode and one kept in a block. The bytes of a link run to a
        // NUL, and the size says where that is, so a NUL inside the target, a size short of
        // it, a size past it and an empty target are each a link that names no path: refused
        // strictly, named by the scan, and read leniently as the bytes up to the NUL.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        for options in [opts_no_csum(), opts_ext2()] {
            for length in [9usize, 200] {
                let target = vec![b't'; length];
                let source = TreeBuilder::new()
                    .symlink(b"/link".to_vec(), target.clone(), m(0o777))
                    .file(b"/z".to_vec(), b"z".to_vec(), m(0o644));
                let image = format(source, 16 * MIB, options).unwrap().into_bytes();
                let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
                let (number, link) = r.lookup_no_follow(b"/link").unwrap();
                assert_eq!(r.read_symlink(&link).unwrap(), target);
                assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
                let stored = if length < 60 {
                    inode_offset(&image, number) + 0x28
                } else {
                    r.map_window(&link, 0, 1, &mut Vec::new()).unwrap()[0] as usize * 4096
                };
                assert_eq!(image[stored..stored + length], target, "where it is kept");

                // A block area whose size reaches sixty is read as a map instead, so a size
                // past the target stays below that here.
                let damage: [(Damage<'_>, &str, &[u8]); 4] = [
                    (
                        &|b| b[stored + 4] = 0,
                        "ends before the size the link records",
                        &target[..4],
                    ),
                    (
                        &|b| set_size(b, number, length as u64 + 1),
                        "ends before the size the link records",
                        &target,
                    ),
                    (
                        &|b| set_size(b, number, length as u64 - 1),
                        "goes on past the size the link records",
                        &target,
                    ),
                    (&|b| b[stored] = 0, "is empty", b""),
                ];
                for (damage, says, left) in damage {
                    let mut bytes = image.clone();
                    damage(&mut bytes);
                    let what = format!("{length} bytes, {says}");
                    let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
                    let inode = r.inode(number).unwrap();
                    assert!(
                        matches!(
                            r.read_symlink(&inode),
                            Err(ReadError::BadLinkTarget { inode, fault }) if fault == says && inode == number
                        ),
                        "{what}"
                    );
                    assert!(scan_says(&bytes, says), "{what}");

                    // Leniently the link is there with what it holds, and one that holds
                    // nothing is left out of a tree something is written from.
                    let mut r = leniently(&bytes);
                    let mut seen = Vec::new();
                    r.walk_tree::<TreeError, _>(|r, entry| {
                        if entry.kind == NodeKind::Symlink {
                            assert_eq!(r.link_target(&entry.node)?, left, "{what}");
                        }
                        seen.push(entry.path);
                        Ok(())
                    })
                    .expect("a lenient walk of the tree");
                    assert_eq!(seen.contains(&b"/link".to_vec()), !left.is_empty());
                    assert!(seen.contains(&b"/z".to_vec()), "{what}");
                    let passed = r.passed_deviations().findings();
                    assert!(passed.iter().any(|f| f.detail.contains(says)), "{passed:?}");
                }
            }
        }
    }

    #[test]
    fn a_lenient_open_keeps_what_it_went_on_past() {
        // A feature this reader does not follow, and a log holding transactions the superblock
        // does not ask to have recovered: a strict open refuses each, and a lenient one answers
        // for it as for anything a read passes.
        let image = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let log = {
            let mut r = leniently(&image);
            assert!(r.passed_deviations().is_empty());
            r.journal_superblock_block().unwrap().expect("a journal") as usize * 4096
        };
        let cases: [(Damage<'_>, &str); 2] = [
            (&|b| b[1024 + 0x63] = 0x40, "0x40000000"),
            (
                &|b| b[log + 0x1f] = 1,
                &ReadError::JournalHoldsTransactions { start: 1 }.to_string(),
            ),
        ];
        for (damage, says) in cases {
            let mut bytes = image.clone();
            damage(&mut bytes);
            assert!(
                Reader::open(std::io::Cursor::new(&bytes)).is_err(),
                "{says}"
            );
            let r = leniently(&bytes);
            let passed = r.passed_deviations().findings();
            assert_eq!(passed.len(), 1, "{passed:?}");
            assert!(passed[0].detail.contains(says), "{says}: {passed:?}");
        }
    }

    #[test]
    fn a_lenient_tree_passes_over_a_name_that_is_no_kind_of_file() {
        // The inode of `/b` with its mode zeroed. Nothing can be written out under that name,
        // and everything beside it can: a lenient tree and a lenient listing leave the name out
        // and say so, where a strict one refuses.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let mut source = TreeBuilder::new().directory(b"/d".to_vec(), m(0o755));
        for name in [&b"/d/a"[..], b"/d/b", b"/d/c"] {
            source = source.file(name.to_vec(), b"x".to_vec(), m(0o644));
        }
        let mut bytes = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let number = Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .lookup(b"/d/b")
            .unwrap()
            .0;
        let at = inode_offset(&bytes, number);
        bytes[at..at + 2].fill(0);

        let paths = |r: &mut Reader<std::io::Cursor<&[u8]>>| {
            let mut paths = Vec::new();
            r.walk_tree::<TreeError, _>(|_, entry| {
                paths.push(entry.path);
                Ok(())
            })
            .map(|()| paths)
        };
        let mut r = leniently(&bytes);
        assert_eq!(
            paths(&mut r).expect("a lenient tree"),
            [&b""[..], b"/d", b"/d/a", b"/d/c", b"/lost+found"]
        );
        let says = ReadError::BadInodeType {
            inode: number,
            file_type: 0,
        }
        .to_string();
        // Nothing is handed out under the name, so what is kept names it.
        let passed = r.passed_deviations().findings();
        assert_eq!(passed.len(), 1, "{passed:?}");
        assert_eq!(passed[0].detail, format!("/d/b: {says}"));
        let dir = r.lookup(b"/d").unwrap().1;
        let listed: Vec<Vec<u8>> = r.list(&dir).unwrap().into_iter().map(|c| c.name).collect();
        assert_eq!(listed, [b"a", b"c"]);

        let mut r = Reader::open(std::io::Cursor::new(&bytes[..])).unwrap();
        assert!(
            matches!(paths(&mut r), Err(TreeError::Malformed { detail, .. }) if detail == says)
        );
        assert!(matches!(r.list(&dir), Err(TreeError::Malformed { detail, .. }) if detail == says));
    }

    #[test]
    fn a_directorys_dot_entries_are_held_to_the_two_the_format_puts_there() {
        // Every listing leaves `.` and `..` out by their names, so a file whose entry is
        // renamed to either is one no listing shows, and a `..` naming another directory is a
        // tree that disagrees with itself. Each is refused strictly and named by the scan, and
        // a lenient walk passes it over and says so.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .directory(b"/d".to_vec(), m(0o755))
            .file(b"/d/aaaa".to_vec(), b"x".to_vec(), m(0o644))
            .file(b"/d/bbbb".to_vec(), b"y".to_vec(), m(0o644))
            .directory(b"/e".to_vec(), m(0o755));
        let image = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let number = |path: &[u8]| {
            let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
            r.lookup(path).unwrap().0
        };
        let (d, e, file) = (number(b"/d"), number(b"/e"), number(b"/d/aaaa"));
        let rename = |bytes: &mut [u8], from: &[u8], to: &[u8]| {
            let at = record_at(&image, b"/d", from);
            bytes[at + 6] = to.len() as u8;
            bytes[at + 8..at + 8 + from.len().max(to.len())].fill(0);
            bytes[at + 8..at + 8 + to.len()].copy_from_slice(to);
        };
        let point = |bytes: &mut [u8], name: &[u8], to: u32| {
            let at = record_at(&image, b"/d", name);
            bytes[at..at + 4].copy_from_slice(&to.to_le_bytes());
        };

        // What each case does, what both the scan and a strict walk say of it, and whether a
        // listing of the directory alone, which knows neither its number nor its parent's,
        // refuses it too.
        let cases: [(Damage<'_>, &str, bool); 7] = [
            (
                &|b| rename(b, b"aaaa", b"."),
                "a `.` entry sits where the format puts none",
                true,
            ),
            (
                &|b| rename(b, b"aaaa", b".."),
                "a `..` entry sits where the format puts none",
                true,
            ),
            (
                &|b| rename(b, b".", b"x"),
                "first entry is not its `.`",
                true,
            ),
            (
                &|b| point(b, b"..", 0),
                "second entry is not its `..`",
                true,
            ),
            (&|b| point(b, b".", e), "the `.` entry names inode", false),
            (&|b| point(b, b"..", e), "the `..` entry names inode", false),
            (
                &|b| point(b, b"..", file),
                "the `..` entry names inode",
                false,
            ),
        ];
        for (damage, says, listing) in cases {
            let mut bytes = image.clone();
            damage(&mut bytes);
            assert!(scan_says(&bytes, says), "{says}");
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let refused = r.walk().expect_err(says).to_string();
            assert!(refused.contains(says), "{says}: {refused}");
            let inode = r.inode(d).unwrap();
            assert_eq!(r.read_dir(&inode).is_err(), listing, "{says}");

            let mut r = leniently(&bytes);
            let walked = r.walk().expect("a lenient walk");
            assert!(walked.iter().any(|w| w.path == b"/d/bbbb"), "{says}");
            let passed = r.passed_deviations().findings();
            assert!(passed.iter().any(|f| f.detail.contains(says)), "{passed:?}");
        }
    }

    #[test]
    fn a_mapping_block_two_inodes_name_is_reported_for_the_second() {
        // One extent node, and two files whose roots are each an index entry naming it. A
        // scan follows the node from the first file and reads it once, and says of the
        // second that its map names a block another map holds. Without that, whatever the
        // second file's tree did with the node went unexamined and unreported.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .file(b"/g".to_vec(), b"y".to_vec(), Metadata::new(0o644, time));
        let pristine = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (f, g, data, blocks_count) = {
            let mut r = Reader::open(std::io::Cursor::new(&pristine)).unwrap();
            let (f, inode) = r.lookup(b"/f").unwrap();
            let g = r.lookup(b"/g").unwrap().0;
            (
                f,
                g,
                r.data_blocks(&inode).unwrap()[0],
                r.superblock().blocks_count,
            )
        };
        assert!(f < g);
        // The node: a leaf mapping one block, written to a block near the end of the
        // filesystem that nothing else names.
        let node_block = blocks_count - 2;
        let mut node = vec![0u8; 4096];
        crate::extent::write_node(
            &ExtentNode::Leaves(vec![crate::ondisk::ExtentLeaf {
                block: 0,
                len: 1,
                start: data,
                initialized: true,
            }]),
            crate::extent::node_capacity(4096),
            &mut node,
        )
        .expect("a well-formed node");
        let point_at_node = |bytes: &mut Vec<u8>, ino: u32| {
            // `i_block` is 0x28 into the inode, `eh_depth` six bytes into that, and the
            // first entry after the header becomes the index entry.
            let off = inode_offset(bytes, ino) + 0x28;
            put_u16(&mut bytes[off..], 6, 1);
            let entry = crate::ondisk::ExtentIdx {
                block: 0,
                leaf: node_block,
            }
            .to_bytes();
            bytes[off + EXTENT_ENTRY_SIZE..off + 2 * EXTENT_ENTRY_SIZE].copy_from_slice(&entry);
            // The file holds its node as well as its block, of eight sectors each.
            let inode = inode_offset(bytes, ino);
            crate::bytes::put_u32(&mut bytes[inode..], 0x1c, 16);
        };
        let at = usize::try_from(node_block).unwrap() * 4096;

        // One file through the node is a tree like any other.
        let mut one = pristine.clone();
        one[at..at + 4096].copy_from_slice(&node);
        point_at_node(&mut one, f);
        let mut r = Reader::open(std::io::Cursor::new(&one)).unwrap();
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());

        // Two is one finding, against the second.
        let mut two = one.clone();
        point_at_node(&mut two, g);
        let mut r = Reader::open(std::io::Cursor::new(&two)).unwrap();
        let report = r.scan();
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
        let named = &report.anomalies()[0];
        assert_eq!(named.severity, Severity::Integrity);
        assert_eq!(named.location.inode, Some(g));
        assert_eq!(named.location.block, Some(node_block));
    }

    #[test]
    fn an_indirect_block_two_block_maps_name_is_reported_for_the_second() {
        // The same in the block-mapped family: two files whose single-indirect pointer, the
        // thirteenth word of `i_block`, names one block. The block is all zeros, a map of
        // holes, so nothing but its being shared is there to report.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .file(b"/g".to_vec(), b"y".to_vec(), Metadata::new(0o644, time));
        let mut options = opts();
        options.feature = FeatureSet::EXT2;
        let mut bytes = format(src, 16 * MIB, options).unwrap().into_bytes();
        let (f, g, blocks_count) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            (
                r.lookup(b"/f").unwrap().0,
                r.lookup(b"/g").unwrap().0,
                r.superblock().blocks_count,
            )
        };
        let shared = u32::try_from(blocks_count - 2).unwrap();
        for ino in [f, g] {
            let at = inode_offset(&bytes, ino) + 0x28 + 12 * 4;
            bytes[at..at + 4].copy_from_slice(&shared.to_le_bytes());
            // The file holds that block as well as its own, of eight sectors each.
            let inode = inode_offset(&bytes, ino);
            crate::bytes::put_u32(&mut bytes[inode..], 0x1c, 16);
        }
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let report = r.scan();
        assert_eq!(report.anomalies().len(), 1, "{:?}", report.anomalies());
        assert_eq!(report.anomalies()[0].location.inode, Some(f.max(g)));
        assert_eq!(
            report.anomalies()[0].location.block,
            Some(u64::from(shared))
        );
    }

    #[test]
    fn a_descriptor_placed_at_the_top_of_the_address_space_is_out_of_range() {
        // A superblock built so that one group's descriptor sits within a block of the end
        // of the 64-bit byte range: 64 KiB blocks, `meta_bg`, and, under `bigalloc`, a group
        // size and a group number whose product is two blocks short of 2^48. The descriptor's first byte is
        // in range and its last is past it, which is a group the filesystem does not have
        // and never an arithmetic the reader carries past the range.
        const BS: usize = 65536;
        const PER_GROUP: u32 = 13_264_529;
        const FIRST: u32 = 21_220_126;
        assert_eq!(u64::from(FIRST) * u64::from(PER_GROUP), (1 << 48) - 2);
        let groups = FIRST + 2;
        let inodes_per_group = 8u32;
        let blocks = u64::from(FIRST + 1) * u64::from(PER_GROUP) + 1;
        let mut image = vec![0u8; 4 * BS];
        {
            let sb = &mut image[1024..2048];
            let mut p32 = |at: usize, v: u32| sb[at..at + 4].copy_from_slice(&v.to_le_bytes());
            p32(0x00, inodes_per_group * groups);
            p32(0x04, blocks as u32);
            p32(0x150, (blocks >> 32) as u32);
            p32(0x18, 6); // 64 KiB blocks
            p32(0x1c, 11); // and clusters of 32 of them, under bigalloc
            p32(0x20, PER_GROUP);
            p32(0x24, PER_GROUP >> 5);
            p32(0x28, inodes_per_group);
            p32(0x4c, 1); // revision 1
            p32(0x54, 11); // first inode
            p32(0x60, 0x2 | 0x10 | 0x80); // filetype, meta_bg, 64bit
            p32(0x64, 0x200); // bigalloc
            sb[0x38..0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
            sb[0x3a..0x3c].copy_from_slice(&1u16.to_le_bytes());
            sb[0x58..0x5a].copy_from_slice(&256u16.to_le_bytes());
            sb[0xfe..0x100].copy_from_slice(&32768u16.to_le_bytes());
        }
        // Group 0's descriptor in block 1: its inode table at block 2.
        image[BS..BS + 4].copy_from_slice(&1u32.to_le_bytes());
        image[BS + 4..BS + 8].copy_from_slice(&1u32.to_le_bytes());
        image[BS + 8..BS + 12].copy_from_slice(&2u32.to_le_bytes());
        // The root, inode 2: a directory of one block, block 3, mapped through its first
        // direct pointer.
        let root = 2 * BS + 256;
        image[root..root + 2].copy_from_slice(&0o040755u16.to_le_bytes());
        image[root + 4..root + 8].copy_from_slice(&(BS as u32).to_le_bytes());
        image[root + 0x1a..root + 0x1c].copy_from_slice(&2u16.to_le_bytes());
        image[root + 0x28..root + 0x2c].copy_from_slice(&3u32.to_le_bytes());
        // Its entries: itself twice, and a name whose inode is in the group past the top.
        let far = inodes_per_group * (FIRST + 1) + 1;
        let dir = &mut image[3 * BS..];
        let mut entry = |at: usize, inode: u32, rec_len: u16, file_type: u8, name: &[u8]| {
            dir[at..at + 4].copy_from_slice(&inode.to_le_bytes());
            dir[at + 4..at + 6].copy_from_slice(&rec_len.to_le_bytes());
            dir[at + 6] = name.len() as u8;
            dir[at + 7] = file_type;
            dir[at + 8..at + 8 + name.len()].copy_from_slice(name);
        };
        entry(0, 2, 12, 2, b".");
        entry(12, 2, 12, 2, b"..");
        entry(24, far, (BS - 24) as u16, 1, b"x");

        let mut r = Reader::open_with(
            std::io::Cursor::new(&image),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("the superblock holds together");
        assert!(matches!(
            r.group_descriptor(FIRST + 1),
            Err(ReadError::OutOfRange { what: "group", .. })
        ));
        // And every read that reaches the inode through the entry answers with an error or
        // a tree, never an arithmetic fault.
        let _ = r.walk();
        let _ = r.lookup(b"/x");
        let _ = r.scan();
    }

    /// Three directories below the root, each with a file, on a filesystem of 4,096 blocks, and
    /// the directories' numbers in the order of their names.
    fn three_directories() -> (Vec<u8>, [u32; 3]) {
        let time = Timestamp::from_secs(1_700_000_000);
        let names = [&b"/a"[..], b"/b", b"/c"];
        let mut src = TreeBuilder::new();
        for name in names {
            src = src
                .directory(name.to_vec(), Metadata::new(0o755, time))
                .file(
                    [name, b"/f"].concat(),
                    b"x".to_vec(),
                    Metadata::new(0o644, time),
                );
        }
        let bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let numbers = names.map(|name| r.lookup(name).unwrap().0);
        assert_eq!(
            r.walk().unwrap().len(),
            7,
            "three directories, three files, lost+found"
        );
        (bytes, numbers)
    }

    #[test]
    fn a_directorys_size_past_its_blocks_costs_no_name_of_the_tree() {
        // A size is one number of an inode, and what a directory holds is in the blocks its map
        // names. So a size as large as the field holds, or as the image, leaves every name to a
        // lenient walk, whichever directories record one.
        let (pristine, [a, b, c]) = three_directories();
        let whole = leniently(&pristine).walk().unwrap();
        for damaged in [&[a][..], &[ROOT_INO], &[a, b, c], &[ROOT_INO, a, b, c]] {
            for size in [0xffff_f000, 16 * MIB, 16 * MIB - 4096, 8192] {
                let mut bytes = pristine.clone();
                for &number in damaged {
                    set_size(&mut bytes, number, size);
                }
                let mut r = leniently(&bytes);
                let given = r.walk().unwrap_or_else(|e| panic!("{size}: {e}"));
                let paths = |walk: &[WalkEntry]| -> Vec<Vec<u8>> {
                    walk.iter().map(|entry| entry.path.clone()).collect()
                };
                assert_eq!(paths(&given), paths(&whole), "{damaged:?}, {size}");
                let named = format!("a size of {size} bytes");
                let passed = r.passed_deviations().findings().iter();
                let named = passed.filter(|found| found.detail.contains(&named));
                assert_eq!(named.count(), 1.min(damaged.len()), "{damaged:?}, {size}");
                let strict = Reader::open(std::io::Cursor::new(&bytes)).unwrap().walk();
                assert!(matches!(
                    strict,
                    Err(ReadError::SizeDisagreesWithMap { .. })
                ));
            }
        }
    }

    #[test]
    fn a_walk_is_refused_where_its_directories_claim_more_blocks_than_the_image_holds() {
        // Each of the three names the same thousand blocks in four places, which is nearly every
        // block of the image, and reading one costs a read for each. A walk reads every
        // directory, so what they claim together is held to the blocks the image has, and the
        // walk is refused where the sum passes it, under either policy. The scan names the same
        // directory.
        let (mut bytes, [a, b, c]) = three_directories();
        for number in [a, b, c] {
            craft_extent_inode(&mut bytes, number, 0o040755, 4, 1000, 2000, 4000 * 4096);
        }
        let mut r = leniently(&bytes);
        assert!(matches!(
            r.walk(),
            Err(ReadError::DirectoryBlocksShared { inode }) if inode == b
        ));
        // A second walk through the same reader starts its count again.
        assert!(matches!(
            r.walk_with(|_, _| Ok::<(), ReadError>(())),
            Err(ReadError::DirectoryBlocksShared { inode }) if inode == b
        ));
        let shared = ReadError::DirectoryBlocksShared { inode: b }.to_string();
        let report = r.scan();
        assert!(
            report.anomalies().iter().any(|a| a.detail == shared),
            "{:?}",
            report.anomalies()
        );
        assert!(
            Reader::open(std::io::Cursor::new(&bytes))
                .unwrap()
                .walk()
                .is_err()
        );
        // A search for what no path reaches passes the directory over, and says so.
        let mut r = leniently(&bytes);
        let tree = r.unreached().expect("a lenient read");
        let passed = tree.passed_deviations().findings();
        assert!(
            passed.iter().any(|found| found.detail.contains(&shared)),
            "{passed:?}"
        );
    }

    /// What one case of a test does to an image.
    type Damage<'a> = &'a dyn Fn(&mut [u8]);

    /// `bytes` opened leniently.
    fn leniently(bytes: &[u8]) -> Reader<std::io::Cursor<&[u8]>> {
        Reader::open_with(
            std::io::Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open")
    }

    /// Whether a scan of `bytes` says `detail`.
    fn scan_says(bytes: &[u8], detail: &str) -> bool {
        let report = leniently(bytes).scan();
        report.anomalies().iter().any(|a| a.detail.contains(detail))
    }

    /// The paths a lenient walk of `bytes` reaches.
    fn paths_of(bytes: &[u8]) -> Vec<Vec<u8>> {
        let entries = leniently(bytes).walk().expect("a lenient walk");
        entries.into_iter().map(|e| e.path).collect()
    }

    /// Record `size` as inode `number`'s, both halves.
    fn set_size(bytes: &mut [u8], number: u32, size: u64) {
        let at = inode_offset(bytes, number);
        bytes[at + 4..at + 8].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[at + 0x6c..at + 0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    }

    #[test]
    fn a_directorys_size_is_held_to_the_blocks_it_maps() {
        // A directory of two blocks of names. Whatever else its size says, a listing taken to
        // the size alone would leave names out or read blocks that are not there: a strict
        // read refuses each, by every way into the directory, the scan names it, and a
        // lenient read lists every name the directory's blocks hold.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        for mapped_by_extents in [true, false] {
            let options = if mapped_by_extents {
                opts_no_csum()
            } else {
                opts_ext2()
            };
            let mut src = TreeBuilder::new().directory(b"/d".to_vec(), m(0o755));
            for i in 0..40 {
                let name = [format!("/d/{i:03}").as_bytes(), &[b'n'; 200][..]].concat();
                src = src.file(name, b"x".to_vec(), m(0o644));
            }
            let image = format(src, 16 * MIB, options).unwrap().into_bytes();
            let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
            let (number, dir) = r.lookup(b"/d").unwrap();
            assert!(dir.size > 2 * 4096, "the directory is more than one block");
            assert_eq!(
                dir.flags.contains(InodeFlags::EXTENTS),
                mapped_by_extents,
                "the fixture maps as the case says"
            );
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            let first = r.read_dir(&dir).unwrap().remove(2).name;
            let whole = paths_of(&image);

            for size in [0, 4095, 4096, dir.size - 1, dir.size + 4096] {
                let mut bytes = image.clone();
                set_size(&mut bytes, number, size);
                let what = format!("extents {mapped_by_extents}, size {size}");
                let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
                let wrong = r.inode(number).unwrap();
                let path = [b"/d/", &first[..]].concat();
                for refused in [
                    r.walk().map(drop),
                    r.read_dir(&wrong).map(drop),
                    r.lookup(&path).map(drop),
                ] {
                    assert!(
                        matches!(refused, Err(ReadError::SizeDisagreesWithMap { size: s, .. }) if s == size),
                        "{what}: {refused:?}"
                    );
                }
                assert!(
                    scan_says(&bytes, &format!("a size of {size} bytes")),
                    "{what}"
                );
                assert_eq!(paths_of(&bytes), whole, "{what}");
                let mut r = leniently(&bytes);
                r.lookup(&path).expect("a lenient lookup");
                assert!(!r.passed_deviations().is_empty(), "{what}");
            }
        }
    }

    #[test]
    fn a_reference_count_takes_room_only_for_the_groups_whose_bitmaps_were_read() {
        // Entries naming the first inode of each of a hundred thousand groups, where the scan
        // read the bitmap of one. A count is held to a link count only for an inode a bitmap
        // marks in use, so only that group is counted: what the count holds is bounded by the
        // bitmaps the source holds, however many groups the entries name.
        let per_group = 8192;
        let mut in_use = InodeUse::new(per_group);
        in_use.push(Some(&[1, 2, 11]));
        let mut references = References::new(per_group);
        for group in 0..100_000u32 {
            references.add(group * per_group + 1, &in_use);
        }
        references.add(2, &in_use);
        references.add(2, &in_use);
        references.add(5, &in_use);
        assert_eq!(references.named.len(), 1);
        assert_eq!(references.count(1), 1);
        assert_eq!(references.count(2), 2);
        assert_eq!(references.count(5), 0, "an inode the bitmap marks free");
    }

    #[test]
    fn a_block_past_a_directorys_size_that_holds_no_records_ends_there() {
        // A directory of one block whose map names a second, past its size, holding a file's
        // bytes rather than records. A strict read refuses the directory for its size. A
        // lenient one lists every name the directory's own block holds, keeps that the block
        // past the size does not frame, and goes on to the rest of the tree.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        for mapped_by_extents in [true, false] {
            let options = if mapped_by_extents {
                opts_no_csum()
            } else {
                opts_ext2()
            };
            let src = TreeBuilder::new()
                .directory(b"/d".to_vec(), m(0o755))
                .file(b"/d/a".to_vec(), b"a".to_vec(), m(0o644))
                .file(b"/d/b".to_vec(), b"b".to_vec(), m(0o644))
                .file(b"/f".to_vec(), vec![0xff; 4096], m(0o644))
                .file(b"/z".to_vec(), b"z".to_vec(), m(0o644));
            let mut bytes = format(src, 16 * MIB, options).unwrap().into_bytes();
            let whole = paths_of(&bytes);
            let (number, data) = {
                let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
                let (number, dir) = r.lookup(b"/d").unwrap();
                assert_eq!(dir.size, 4096, "the directory is one block");
                let (_, file) = r.lookup(b"/f").unwrap();
                (number, r.data_blocks(&file).unwrap()[0])
            };
            let at = inode_offset(&bytes, number) + Inode::BLOCK_OFFSET;
            if mapped_by_extents {
                // A second leaf in the root, for logical block 1.
                put_u16(&mut bytes[at..], 2, 2);
                crate::ondisk::put_u32(&mut bytes[at..], 24, 1);
                put_u16(&mut bytes[at..], 28, 1);
                put_u16(&mut bytes[at..], 30, 0);
                crate::ondisk::put_u32(&mut bytes[at..], 32, data as u32);
            } else {
                crate::ondisk::put_u32(&mut bytes[at..], 4, data as u32);
            }
            let what = format!("extents {mapped_by_extents}");

            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert!(
                matches!(r.walk(), Err(ReadError::SizeDisagreesWithMap { .. })),
                "{what}"
            );
            let mut r = leniently(&bytes);
            let paths: Vec<_> = r
                .walk()
                .expect("a lenient walk")
                .into_iter()
                .map(|e| e.path)
                .collect();
            assert_eq!(paths, whole, "{what}");
            let passed = r.passed_deviations().findings();
            assert!(
                passed.iter().any(|f| f.detail.contains("DirEntry")),
                "{what}: {passed:?}"
            );
        }
    }

    #[test]
    fn a_damaged_directory_block_costs_a_lenient_read_the_names_past_the_damage() {
        // A directory of one block and one of many, on a filesystem with checksums and an index,
        // on one with an index alone, and on one with neither. Each block of each is lost from
        // its first byte and from its middle on, as a sector an imager wrote zeros for is. A
        // strict read refuses the tree. A lenient one lists every name outside the directory and
        // every name of it that lies before the damage, finds each by its path, and says which
        // directory files may be missing from.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let mut ext3 = opts_ext2();
        ext3.feature = FeatureSet::EXT3;
        for (what, options) in [("ext4", opts()), ("ext3", ext3), ("ext2", opts_ext2())] {
            let mut src = TreeBuilder::new()
                .directory(b"/big".to_vec(), m(0o755))
                .directory(b"/one".to_vec(), m(0o755))
                .file(b"/z".to_vec(), b"z".to_vec(), m(0o644));
            for i in 0..100 {
                let mut path = format!("/big/{i:03}-").into_bytes();
                path.resize(200, b'x');
                src = src.file(path, b"b".to_vec(), m(0o644));
            }
            for i in 0..20 {
                let mut path = format!("/one/{i:03}-").into_bytes();
                path.resize(120, b'x');
                src = src.file(path, b"o".to_vec(), m(0o644));
            }
            let bytes = format(src, 64 * MIB, options).unwrap().into_bytes();
            let whole = paths_of(&bytes);
            for dir in [&b"/one"[..], b"/big"] {
                let blocks = {
                    let mut r = leniently(&bytes);
                    let (_, inode) = r.lookup(dir).unwrap();
                    r.data_blocks(&inode).unwrap()
                };
                assert_eq!(blocks.len() > 1, dir == b"/big", "{what}: {blocks:?}");
                for (&block, from) in blocks.iter().flat_map(|b| [(b, 0), (b, 2048)]) {
                    let what = format!("{what} {} block {block} from {from}", dir.escape_ascii());
                    let at = usize::try_from(block).unwrap() * 4096;
                    // The names whose records lie before the damage.
                    let mut before = HashSet::new();
                    let mut off = 0;
                    while off < from {
                        let (entry, len) = DirEntry::read_from(&bytes[at + off..at + 4096], 4096)
                            .expect("a record");
                        if entry.inode != 0 && off + len <= from {
                            before.insert([dir, b"/", &entry.name].concat());
                        }
                        off += len;
                    }
                    let mut elsewhere: HashSet<Vec<u8>> = whole.iter().cloned().collect();
                    let mut off = 0;
                    while off < 4096 {
                        let Ok((entry, len)) =
                            DirEntry::read_from(&bytes[at + off..at + 4096], 4096)
                        else {
                            break;
                        };
                        elsewhere.remove(&[dir, b"/", &entry.name].concat());
                        off += len;
                    }
                    let mut damaged = bytes.clone();
                    damaged[at + from..at + 4096].fill(0);

                    let mut strict = Reader::open(std::io::Cursor::new(&damaged)).unwrap();
                    // The second half of an index node may hold nothing.
                    let mut off = 0;
                    while off < 4096 {
                        match DirEntry::read_from(&damaged[at + off..at + 4096], 4096) {
                            Ok((_, len)) => off += len,
                            Err(_) => break,
                        }
                    }
                    let breaks = off < 4096;
                    if breaks || what.starts_with("ext4") {
                        assert!(strict.walk().is_err(), "{what}: a strict walk");
                    }
                    let mut r = leniently(&damaged);
                    let walked: Vec<_> = r
                        .walk()
                        .unwrap_or_else(|e| panic!("{what}: {e}"))
                        .into_iter()
                        .map(|e| (e.path, e.number))
                        .collect();
                    let paths: HashSet<_> = walked.iter().map(|(path, _)| path.clone()).collect();
                    for path in &elsewhere {
                        assert!(paths.contains(path), "{what}: {}", path.escape_ascii());
                    }
                    for path in before.iter().filter(|path| whole.contains(path)) {
                        assert!(paths.contains(path), "{what}: {}", path.escape_ascii());
                    }
                    for path in &paths {
                        assert!(whole.contains(path), "{what}: {}", path.escape_ascii());
                    }
                    let passed = r.passed_deviations().findings();
                    let says = format!("{}: ", dir.escape_ascii());
                    if breaks {
                        assert!(
                            passed.iter().any(|f| f.detail.starts_with(&says)
                                && f.detail
                                    .ends_with("files may be missing from this directory")
                                && f.to_string().contains(&format!("block {block}"))),
                            "{what}: {passed:?}"
                        );
                    }
                    // A lookup finds what the walk lists and nothing else.
                    for path in &whole {
                        let found = r.lookup(path).map(|(number, _)| number);
                        match walked.iter().find(|(walked, _)| walked == path) {
                            Some(&(_, number)) => assert_eq!(found, Ok(number), "{what}"),
                            None => assert!(
                                matches!(found, Err(ReadError::NotFound { .. })),
                                "{what}: {found:?}"
                            ),
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_lenient_lookup_finds_what_is_listed_where_the_index_leads_elsewhere() {
        // An index whose nodes parse and whose root leads every hash to the first node: a sector
        // of it from another disk. The entries themselves are as they were.
        let mut bytes = two_level_directory();
        let (root, first) = {
            let mut r = leniently(&bytes);
            let (_, dir) = r.lookup(b"/bigdir").unwrap();
            let index = r.index_of(&dir).unwrap().expect("an index");
            let entries = read_dx_entries(&index.root, DX_ROOT_COUNT_OFFSET).unwrap();
            assert!(entries.len() > 1, "{entries:?}");
            let root = usize::try_from(index.blocks[0]).unwrap() * 1024;
            (root, (entries.len(), entries[0].block))
        };
        for entry in 1..first.0 {
            let at = root + DX_ROOT_COUNT_OFFSET + entry * 8 + 4;
            crate::ondisk::put_u32(&mut bytes, at, first.1);
        }
        let mut r = leniently(&bytes);
        let (_, dir) = r.lookup(b"/bigdir").unwrap();
        let mut astray = 0;
        for i in (0..800).step_by(40) {
            let path = big_entry(i);
            let name = &path[b"/bigdir/".len()..];
            astray += u32::from(r.find_in(&dir, name).unwrap() == Indexed::Absent);
            assert!(r.lookup(&path).is_ok(), "{}", path.escape_ascii());
        }
        assert!(astray > 0, "no name is one the index leads away from");
        assert!(matches!(
            r.lookup(b"/bigdir/none"),
            Err(ReadError::NotFound { .. })
        ));
    }

    #[test]
    fn a_directory_block_the_image_does_not_hold_costs_a_lenient_read_its_names_alone() {
        // A directory whose one block the map puts past the filesystem, and past the end of an
        // image cut short.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let src = TreeBuilder::new()
            .directory(b"/d".to_vec(), m(0o755))
            .file(b"/d/a".to_vec(), b"a".to_vec(), m(0o644))
            .file(b"/z".to_vec(), b"z".to_vec(), m(0o644));
        let bytes = format(src, 16 * MIB, opts_ext2()).unwrap().into_bytes();
        let (number, _) = leniently(&bytes).lookup(b"/d").unwrap();
        let map = inode_offset(&bytes, number) + Inode::BLOCK_OFFSET;
        for (block, held) in [(0x7fff_ffff, bytes.len()), (4000, 3999 * 4096)] {
            let mut damaged = bytes[..held].to_vec();
            crate::ondisk::put_u32(&mut damaged[map..], 0, block);
            let mut r = leniently(&damaged);
            let paths: Vec<_> = r.walk().unwrap().into_iter().map(|e| e.path).collect();
            assert_eq!(paths, [&b"/d"[..], b"/lost+found", b"/z"], "block {block}");
            assert!(
                r.passed_deviations().findings().iter().any(|f| f
                    .detail
                    .starts_with(&format!("/d: reference to block {block} "))),
                "{:?}",
                r.passed_deviations()
            );
            assert!(matches!(r.lookup(b"/d/a"), Err(ReadError::NotFound { .. })));
        }
        let mut damaged = bytes;
        crate::ondisk::put_u32(&mut damaged[map..], 0, 0x7fff_ffff);
        assert!(
            Reader::open(std::io::Cursor::new(&damaged))
                .unwrap()
                .walk()
                .is_err()
        );
    }

    #[test]
    fn an_inline_directory_whose_second_region_does_not_read_gives_the_names_of_its_first() {
        // A directory kept in its inode with one name in the block area, and no `system.data`
        // to hold the rest.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let src = TreeBuilder::new()
            .directory(b"/d".to_vec(), m(0o755))
            .file(b"/d/a".to_vec(), b"a".to_vec(), m(0o644))
            .file(b"/z".to_vec(), b"z".to_vec(), m(0o644));
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let (number, file) = {
            let mut r = leniently(&bytes);
            (r.lookup(b"/d").unwrap().0, r.lookup(b"/d/a").unwrap().0)
        };
        let incompat = 1024 + 0x60;
        let word = get_u32(&bytes, incompat) | INCOMPAT_INLINE_DATA;
        crate::ondisk::put_u32(&mut bytes, incompat, word);
        let at = inode_offset(&bytes, number);
        let flags = InodeFlags::INLINE_DATA.bits();
        crate::ondisk::put_u32(&mut bytes, at + 32, flags);
        set_size(&mut bytes, number, 60);
        let area = &mut bytes[at + Inode::BLOCK_OFFSET..][..Inode::BLOCK_BYTES];
        area.fill(0);
        crate::ondisk::put_u32(area, 0, ROOT_INO);
        crate::ondisk::put_u32(area, 4, file);
        put_u16(area, 8, 56);
        area[10..13].copy_from_slice(&[1, 1, b'a']);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(matches!(r.walk(), Err(ReadError::BadInlineData { .. })));
        let mut r = leniently(&bytes);
        let paths: Vec<_> = r.walk().unwrap().into_iter().map(|e| e.path).collect();
        assert_eq!(paths, [&b"/d"[..], b"/d/a", b"/lost+found", b"/z"]);
        assert!(
            r.passed_deviations().findings().iter().any(|f| {
                f.detail.starts_with("/d: ") && f.detail.contains("no system.data attribute")
            }),
            "{:?}",
            r.passed_deviations()
        );
        assert_eq!(r.lookup(b"/d/a").unwrap().0, file);
    }

    #[test]
    fn a_map_that_does_not_read_is_kept_once_as_its_inodes() {
        // A file whose one extent starts at a block the filesystem does not have. Its size is
        // held to its map by the walk and again by each read of its end, and the map's fault is
        // kept as the file's extent tree's, under its inode, whichever of them meets it.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), vec![b'x'; 1500], Metadata::new(0o644, time));
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = leniently(&bytes).lookup(b"/f").unwrap().0;
        let at = inode_offset(&bytes, number) + Inode::BLOCK_OFFSET + 12 + 8;
        crate::ondisk::put_u32(&mut bytes[at..], 0, 0x7fff_ffff);
        let mut r = leniently(&bytes);
        let entries = r.walk().expect("a lenient walk");
        let file = entries
            .iter()
            .find(|e| e.path == b"/f")
            .unwrap()
            .inode
            .clone();
        assert!(r.read_data_to(&file, std::io::sink()).is_err());
        let kept = r.passed_deviations().findings();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(kept[0].category, "extent tree");
        assert!(
            kept[0]
                .coordinates
                .iter()
                .any(|(word, at)| word == "inode" && *at == u64::from(number)),
            "{kept:?}"
        );
    }

    #[test]
    fn only_the_inodes_the_orphans_name_are_let_keep_blocks_past_their_size() {
        // A file of five blocks whose size is cut to under one. Only an inode the last driver
        // left on the orphan list may hold blocks its size has been cut short of: the superblock
        // heading the list with another inode, or with one that names this one next, says
        // nothing of any inode the list does not reach.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/a".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .file(
                b"/b".to_vec(),
                vec![b'y'; 5 * 4096],
                Metadata::new(0o644, time),
            )
            .file(b"/c".to_vec(), b"z".to_vec(), Metadata::new(0o644, time));
        let mut image = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = |image: &[u8], path: &[u8]| leniently(image).lookup(path).unwrap().0;
        let (a, b, c) = (
            number(&image, b"/a"),
            number(&image, b"/b"),
            number(&image, b"/c"),
        );
        set_size(&mut image, b, 1000);
        let head = 1024 + LAST_ORPHAN_OFFSET;
        // `/c` names `/b` next on the list, in its deletion time.
        let next = inode_offset(&image, c) + 0x14;
        for (heads, names, held) in [
            (0, 0, false),
            (a, 0, false),
            (c, 0, false),
            (c, b, true),
            (b, 0, true),
        ] {
            let mut bytes = image.clone();
            crate::ondisk::put_u32(&mut bytes, head, heads);
            crate::ondisk::put_u32(&mut bytes, next, names);
            let walked = Reader::open(std::io::Cursor::new(&bytes)).unwrap().walk();
            assert_eq!(
                walked.is_ok(),
                held,
                "the list headed by {heads}, {c} naming {names}: {walked:?}"
            );
        }
        // The orphan file names its inodes in its blocks, where its feature bit says it holds
        // some.
        let (file, first) = {
            let mut r = leniently(&image);
            assert!(
                r.feature().has_orphan_file(),
                "the image keeps an orphan file"
            );
            let file = r.superblock().orphan_file_inum;
            let inode = r.inode(file).unwrap();
            (file, r.data_blocks(&inode).unwrap()[0] as usize * 4096)
        };
        assert_ne!(file, 0);
        for (named, held) in [(a, false), (b, true)] {
            let mut bytes = image.clone();
            crate::ondisk::put_u32(&mut bytes, first, named);
            let ro_compat = get_u32(&bytes, 1024 + 0x64) | RO_COMPAT_ORPHAN_PRESENT;
            crate::ondisk::put_u32(&mut bytes, 1024 + 0x64, ro_compat);
            let walked = Reader::open(std::io::Cursor::new(&bytes)).unwrap().walk();
            assert_eq!(walked.is_ok(), held, "the orphan file naming {named}");
        }
    }

    #[test]
    fn an_encrypted_file_is_known_where_the_walk_reaches_it() {
        // A file flagged encrypted. On a filesystem without `encrypt` the flag means nothing:
        // a strict walk refuses the inode carrying it, and a lenient one keeps it and reads the
        // bytes as they are. On one with the feature the content is ciphertext, and the walk a
        // tree is written out by refuses the file where it reaches it, before its content is
        // asked for.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(
                b"/a".to_vec(),
                b"plain".to_vec(),
                Metadata::new(0o644, time),
            )
            .file(b"/b".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut image = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = leniently(&image).lookup(b"/a").unwrap().0;
        let at = inode_offset(&image, number) + 0x20;
        let flags = get_u32(&image, at) | InodeFlags::ENCRYPT.bits();
        crate::ondisk::put_u32(&mut image, at, flags);

        let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
        assert!(matches!(
            r.walk(),
            Err(ReadError::FlagWithoutFeature {
                flag: "encrypt",
                ..
            })
        ));
        assert!(matches!(
            r.lookup(b"/a"),
            Err(ReadError::FlagWithoutFeature {
                flag: "encrypt",
                ..
            })
        ));
        let mut r = leniently(&image);
        let (_, a) = r.lookup(b"/a").unwrap();
        assert_eq!(r.read_data(&a).unwrap(), b"plain");
        assert!(!r.passed_deviations().is_empty());

        let mut bytes = image.clone();
        let incompat = get_u32(&bytes, 1024 + 0x60) | INCOMPAT_ENCRYPT;
        crate::ondisk::put_u32(&mut bytes, 1024 + 0x60, incompat);
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let options = OpenOptions::new().policy(policy);
            let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &options).unwrap();
            let mut met = Vec::new();
            let walked = r.walk_tree::<TreeError, _>(|_, entry| {
                met.push(entry.path);
                Ok(())
            });
            assert!(
                matches!(walked, Err(TreeError::Unsupported { .. })),
                "{policy:?}: {walked:?}"
            );
            assert!(!met.contains(&b"/a".to_vec()), "{policy:?}");
        }
    }

    #[test]
    fn the_root_is_held_to_the_flags_every_inode_is() {
        // An encrypt flag on the root of a filesystem without `encrypt`, which the scan names.
        // Every read that begins at the root meets it there, as it meets one on any other inode:
        // a strict one refuses, and a lenient one keeps it and reads on.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/a".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        let mut image = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let at = inode_offset(&image, ROOT_INO) + 0x20;
        let flags = get_u32(&image, at) | InodeFlags::ENCRYPT.bits();
        crate::ondisk::put_u32(&mut image, at, flags);
        let fault = ReadError::FlagWithoutFeature {
            inode: ROOT_INO,
            flag: "encrypt",
        };

        let strict = || Reader::open(std::io::Cursor::new(&image)).unwrap();
        assert!(!strict().scan().is_clean());
        assert_eq!(strict().walk().unwrap_err(), fault);
        assert_eq!(strict().lookup(b"/").unwrap_err(), fault);
        assert_eq!(strict().lookup(b"/a").unwrap_err(), fault);
        let mut met = 0;
        let walked = strict().walk_tree::<TreeError, _>(|_, _| {
            met += 1;
            Ok(())
        });
        assert_eq!(walked, Err(TreeError::from(fault.clone())));
        assert_eq!(met, 0, "nothing is given of a tree whose root is refused");

        let mut r = leniently(&image);
        assert_eq!(r.walk().unwrap().len(), 2);
        let kept = r.passed_deviations().findings();
        assert!(
            kept.iter().any(|f| f.detail.contains(&fault.to_string())),
            "{kept:?}"
        );
        assert!(leniently(&image).lookup(b"/a").is_ok());
    }

    #[test]
    fn a_scan_reads_an_inode_table_block_once_for_the_names_of_a_directory() {
        // Six hundred names in the order of their hashes, over forty blocks of inodes. The scan
        // reads the inodes in their own order too, so each table block is asked for by the names
        // once and by that once, and the cache may give up a block in between.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new();
        for i in 0..600u32 {
            src = src.file(
                format!("/f{i}").into_bytes(),
                Vec::new(),
                Metadata::new(0o644, time),
            );
        }
        let image = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let table = leniently(&image).group_descriptor(0).unwrap().inode_table * 4096;
        let (source, reads) = Counting::new(image.clone());
        let mut r = Reader::open(source).unwrap().with_table_capacity(8);
        reads.borrow_mut().clear();
        assert!(r.scan().is_clean());
        let mut each: HashMap<u64, u32> = HashMap::new();
        for &(at, _) in reads.borrow().iter() {
            if (table..table + 40 * 4096).contains(&at) {
                *each.entry(at / 4096).or_default() += 1;
            }
        }
        assert_eq!(each.len(), 39, "the blocks of the inodes in use");
        let most = each.values().max().unwrap();
        assert!(*most <= 6, "{each:?}");

        // A type that is not the one its name records is found in a block taken for another
        // name's inode, and so is a directory's second name.
        let number = leniently(&image).lookup(b"/f300").unwrap().0;
        let mut bytes = image.clone();
        let at = inode_offset(&bytes, number);
        put_u16(&mut bytes, at, 0o120777);
        let report = leniently(&bytes).scan();
        let fault = ReadError::DirEntryType {
            inode: number,
            recorded: FileType::RegFile.to_u8(),
        };
        assert!(
            report
                .anomalies()
                .iter()
                .any(|f| f.detail.contains(&fault.to_string())),
            "{report:?}"
        );
    }

    #[test]
    fn the_types_a_scan_keeps_are_the_ones_the_modes_name() {
        let mut types = FileTypes::default();
        assert_eq!(types.get(17), None);
        for (number, mode, held) in [
            (17, 0o100644, 0o100000),
            (18, 0o040755, 0o040000),
            (32, 0o140777, 0o140000),
            (16, 0o010000, 0o010000),
            // No type of file, one of them the four bits that stand for an inode not read.
            (20, 0o000644, 0),
            (21, 0o170000, 0),
            (u32::MAX, 0o120777, 0o120000),
        ] {
            types.set(number, mode);
            assert_eq!(types.get(number), Some(held), "{number}");
        }
        assert_eq!(types.get(19), None);
        types.set(17, 0o020600);
        assert_eq!(types.get(17), Some(0o020000));
        assert_eq!(types.get(18), Some(0o040000));
    }

    #[test]
    fn a_files_size_is_held_to_the_blocks_it_maps() {
        // Ten blocks of a file. Its size may end anywhere in the last block, at its start, or
        // past it, where the rest is a hole. One that leaves a block out altogether is a file
        // cut short, and one past what the map reaches is no file's.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        for (options, largest) in [
            (opts_no_csum(), (1u64 << 44) - 1),
            (opts_ext2(), 4_402_345_721_856),
        ] {
            let source = TreeBuilder::new().file(b"/f".to_vec(), vec![7; 40_000], m);
            let image = format(source, 16 * MIB, options).unwrap().into_bytes();
            let number = Reader::open(std::io::Cursor::new(&image))
                .unwrap()
                .lookup(b"/f")
                .unwrap()
                .0;
            let last = 9 * 4096;
            for (size, sound) in [
                (last, true),
                (last + 1, true),
                (45_000, true),
                (largest, true),
                (last - 1, false),
                (100, false),
                (0, false),
                (largest + 1, false),
            ] {
                let mut bytes = image.clone();
                set_size(&mut bytes, number, size);
                let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
                let inode = r.inode(number).unwrap();
                let walked = r.walk();
                assert_eq!(walked.is_ok(), sound, "size {size}: {walked:?}");
                if size <= 45_000 && size != 0 {
                    let read = r.read_data(&inode);
                    assert_eq!(read.is_ok(), sound, "size {size}: {read:?}");
                    let read = r.read_data_to(&inode, std::io::sink());
                    assert_eq!(read.is_ok(), sound, "size {size}: {read:?}");
                }
                let named = scan_says(&bytes, &format!("a size of {size} bytes"));
                assert_eq!(named, !sound, "size {size}");
                leniently(&bytes).walk().expect("a lenient walk");

                // A mount still to finish with an inode may have cut its size and not yet its
                // blocks, and the orphan list the superblock heads names the inode.
                crate::ondisk::put_u32(&mut bytes, 1024 + LAST_ORPHAN_OFFSET, number);
                let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
                r.walk().expect("a size a mount is still to finish with");
            }
        }
    }

    #[test]
    fn directories_claiming_more_blocks_than_the_image_holds_stop_being_walked() {
        // Eight directories each name the same thousand blocks in four places, which only a
        // crafted image does, and the fifth takes what they name past the 16,384 blocks the
        // image has. Walking each one's content costs what it names, so a scan walks the
        // directory that passes the image's blocks, reports that once, and walks no directory
        // after it. Without the bound the cost is directories times blocks, and a block map
        // makes both as large as the image allows.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        for number in 3u32..=10 {
            craft_extent_inode(&mut bytes, number, 0o040755, 4, 1000, 2000, 4000 * 4096);
        }
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        let shared: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| {
                a.detail
                    .contains("claim more blocks than the filesystem holds")
            })
            .collect();
        assert_eq!(shared.len(), 1, "{shared:?}");
        assert_eq!(shared[0].location.inode, Some(7));
        let walked = |n: u32| {
            report
                .anomalies()
                .iter()
                .filter(|a| a.location.inode == Some(n) && a.location.block.is_some())
                .count()
        };
        assert!(
            (3..=7).all(|n| walked(n) == 1000),
            "the directory that passes the bound is walked"
        );
        assert!((8..=10).all(|n| walked(n) == 0), "and none after it");
    }

    #[test]
    fn a_report_stops_at_its_cap_and_says_so() {
        // How many findings an image yields is the image's own claim, so a report bounds
        // what it holds: a handful of crafted inodes can name every block in the image,
        // and each block that fails its tail is a finding. The scan stops at the cap and
        // records that it did, rather than growing a report in proportion to what a
        // crafted image asks for.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        // The reserved inodes the bitmap already marks in use. Three of them, each naming
        // four thousand of the image's blocks, is more than the cap holds. Each is as long as
        // the blocks it names, so together they claim fewer than the image holds and the
        // scan walks every one.
        for number in [3u32, 4, 5] {
            craft_extent_inode(&mut bytes, number, 0o040755, 1, 4000, 2000, 4000 * 4096);
        }

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        assert!(
            report.is_truncated(),
            "a report past the cap says it stopped short"
        );
        assert_eq!(
            report.anomalies().len(),
            crate::FindingReport::MAX_FINDINGS,
            "a truncated report holds exactly the cap"
        );
        // The truncation reaches every projection: a consumer of any of them must be able
        // to tell a complete report from one that stopped.
        let projected = report.to_report();
        assert!(projected.to_json().contains("\"truncated\":true"));
        assert!(projected.to_table().contains("report truncated at 10000"));
        assert!(
            projected
                .to_sarif(None)
                .contains("\"toolExecutionNotifications\""),
            "SARIF records the short run as a notification about the invocation"
        );
        // The findings still stand: a truncated report is a floor, not a blank verdict.
        assert!(report.has_fatal(ReadPolicy::Strict));

        // And the cap is a knob, not a constant: a caller reading with a gigabyte to
        // spare tightens it and gets a report that says it stopped that much sooner —
        // and says so naming the bound that applied. A notice quoting the default
        // constant would tell a caller who asked for seven that ten thousand were found.
        let mut tight = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .limits(Limits::new().max_findings(7)),
        )
        .unwrap();
        let short = tight.scan();
        assert!(short.is_truncated());
        assert_eq!(short.anomalies().len(), 7);
        let notice = "report truncated at 7 findings; the rest of the image was not scanned";
        let short = short.to_report();
        assert!(short.to_table().contains(notice), "{}", short.to_table());
        assert!(short.to_sarif(None).contains(notice));

        // A cap of zero stops the scan before it reads a group. The report is empty, and
        // it is *not* clean: an absence of findings from a scan that never looked is not
        // a verdict about the image.
        let mut none = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .limits(Limits::new().max_findings(0)),
        )
        .unwrap();
        let empty = none.scan();
        assert!(empty.is_truncated());
        assert!(empty.anomalies().is_empty());
        assert!(
            !empty.is_clean(),
            "a truncated report claimed the image was clean"
        );
        let empty = empty.to_report();
        assert!(empty.to_json().contains("\"clean\":false"));
        assert!(empty.to_table().contains("report truncated at 0 findings"));
    }

    #[test]
    fn a_walk_is_bounded_by_the_names_the_source_has_room_for() {
        // Distinct directory inodes may map the *same* data blocks, so a crafted image can
        // describe an unbounded number of names from a handful of blocks. Every name a
        // well-formed filesystem holds spends at least a dirent's worth of its own blocks,
        // so the source's length bounds the walk without ever reaching a real image.
        let source = TreeBuilder::new()
            .directory(
                b"/a".to_vec(),
                Metadata::new(0o755, Timestamp::from_secs(0)),
            )
            .file(
                b"/a/f".to_vec(),
                b"x".to_vec(),
                Metadata::new(0o644, Timestamp::from_secs(0)),
            );
        let image = format(source, 64 * MIB, opts()).unwrap();
        let bytes = image.into_bytes();

        // At the default limits every name comes back: the structural bound on a 64 MiB
        // image is millions of names, and this tree has three.
        let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &OpenOptions::new()).unwrap();
        let full = r.walk().unwrap();
        assert!(full.len() >= 3, "{full:?}");

        // A caller-set cap refuses rather than truncating: a short list with nothing to
        // say it is short is a silent loss, and a walk is what a caller extracts a tree
        // from.
        let mut capped = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(2)),
        )
        .unwrap();
        assert!(matches!(
            capped.walk(),
            Err(ReadError::WalkTooLarge { limit: 2 })
        ));
    }

    #[test]
    fn the_names_a_walk_has_found_count_against_its_bound_too() {
        // The bound governs the frontier, not only what has been handed to the visitor. It
        // has to: each visit may discover a whole directory's worth of names, so a bound on
        // visits alone would leave the frontier bounded by the product rather than by the
        // bound — and distinct directory inodes may map the same blocks, so a small image
        // can present many such directories.
        let time = Timestamp::from_secs(0);
        let mut source = TreeBuilder::new();
        for n in 0..8u8 {
            source = source.file(
                format!("/f{n}").into_bytes(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            );
        }
        let bytes = format(source, 64 * MIB, opts()).unwrap().into_bytes();

        let mut capped = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(3)),
        )
        .unwrap();
        let mut visited = 0usize;
        let stopped = capped.walk_with::<ReadError>(|_, _| {
            visited += 1;
            Ok(())
        });
        assert!(matches!(stopped, Err(ReadError::WalkTooLarge { limit: 3 })));
        // And it is refused where the frontier passes the bound, not after a bound's worth
        // of names has been visited off the front of it.
        assert_eq!(visited, 0, "the walk stopped before it spent the memory");
    }

    #[test]
    fn the_bounds_are_measured_from_the_filesystem_and_not_from_the_source() {
        // Every structural bound is derived from this: the blocks a scan walks, the inodes
        // it verifies, the names a walk may find. All three are statements about the
        // filesystem, which begins at the offset the image was opened at — so a small
        // partition inside a large disk image must be bounded by the partition.
        const BASE: usize = 1 << 20;
        const TRAILING: usize = 3 << 20;

        let source = TreeBuilder::new().file(
            b"/f".to_vec(),
            b"x".to_vec(),
            Metadata::new(0o644, Timestamp::from_secs(0)),
        );
        let image = format(source, 8 * MIB, opts()).unwrap().into_bytes();

        let mut disk = vec![0u8; BASE];
        disk.extend_from_slice(&image);
        disk.extend_from_slice(&vec![0u8; TRAILING]);

        let mut r = Reader::open_with(
            std::io::Cursor::new(&disk),
            &OpenOptions::new().base(BASE as u64),
        )
        .unwrap();
        assert_eq!(
            r.source_len(),
            (image.len() + TRAILING) as u64,
            "what is in front of the filesystem is not the filesystem's to be bounded by"
        );
        // The filesystem itself still reads whole: the bound is a ceiling, and tightening
        // it must not refuse an image that fits under it.
        assert!(r.walk().unwrap().iter().any(|e| e.path == b"/f"));
    }

    #[test]
    fn a_window_takes_only_the_extent_leaves_it_falls_in() {
        // `map_window` says only the mapping structures the window touches are read. The tar
        // path streams through an 8 KiB window, so a descent that read the whole extent tree
        // for each window would walk it once per two blocks.
        //
        // The descent is bounded by the window at both ends: an index entry whose
        // subtree lies outside it is skipped without its child block being read, and a leaf
        // outside it is not collected. Only the second is observable on a tree small enough
        // for this harness to build — a multi-level tree needs a file the allocator will not
        // lay out contiguously, which nothing here can ask for — so that is what is asserted,
        // and it is the same bound applied at the level above.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(
            b"/f".to_vec(),
            vec![b'x'; 64 * 4096],
            Metadata::new(0o644, time),
        );
        let bytes = format(src, 16 * MIB, opts()).unwrap().into_bytes();

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, inode) = r.lookup(b"/f").unwrap();
        assert!(
            !r.extent_leaves_in(&inode, 0..64, &mut Vec::new())
                .unwrap()
                .is_empty(),
            "the file's own blocks are in the window that covers them"
        );
        assert!(
            r.extent_leaves_in(&inode, 1_000..1_064, &mut Vec::new())
                .unwrap()
                .is_empty(),
            "a window past everything the file maps takes no leaf"
        );
        // And the whole-tree form is still the whole tree, which is what the scan reads.
        assert_eq!(
            r.extent_leaves(&inode).unwrap(),
            r.extent_leaves_in(&inode, 0..u64::MAX, &mut Vec::new())
                .unwrap()
        );
    }

    #[test]
    fn a_directory_answers_to_the_walk_cap_and_reads_each_of_its_blocks_once() {
        // `Limits::max_walk_entries` says it governs a single directory as well as a tree,
        // and it did not: a whole listing was gathered before a tree walk consulted the cap
        // once. A mapping may point every one of its slots at one block — nothing in the
        // format stops it, and a directory of eight gibibytes' apparent length can do it
        // from ten kilobytes of real content — so a listing that read each named block
        // yielded that block's entries a million times over before any bound applied.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        for i in 0..64 {
            src = src.file(
                format!("/d/f{i:03}").into_bytes(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            );
        }
        let bytes = format(src, 16 * MIB, opts()).unwrap().into_bytes();

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(8)),
        )
        .unwrap();
        let (_, dir) = r.lookup(b"/d").unwrap();
        assert!(
            matches!(r.read_dir(&dir), Err(ReadError::WalkTooLarge { limit: 8 })),
            "one directory answers to the cap where it is read"
        );

        // And the same directory under no cap lists each of its names once, which is what
        // reading a repeated block twice would break.
        let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &OpenOptions::new()).unwrap();
        let (_, dir) = r.lookup(b"/d").unwrap();
        let names: Vec<Vec<u8>> = r
            .read_dir(&dir)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        let unique: HashSet<&Vec<u8>> = names.iter().collect();
        assert_eq!(names.len(), unique.len(), "a name is listed once");
    }

    #[test]
    fn a_walk_stops_at_a_path_longer_than_a_walk_builds() {
        // Nothing in the format bounds how deep a tree nests, and the walk's entry cap counts
        // names rather than the bytes their paths occupy — so a tree of directories each
        // holding one entry naming the next stays under every count while its paths grow by
        // a component each and cost the walk their sum. The walk holds the paths it hands out
        // to `PATH_MAX`, and stops at the first past it and says so.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new();
        let mut path = String::new();
        // Each component is 40 bytes, so a hundred and twenty of them run past 4096.
        for i in 0..120 {
            path.push('/');
            path.push_str(&format!("{i:03}-a-component-of-substantial-length"));
            src = src.directory(path.clone().into_bytes(), Metadata::new(0o755, time));
        }
        assert!(
            path.len() > 4096,
            "the fixture reaches past a path's length"
        );
        let bytes = format(src, 32 * MIB, opts()).unwrap().into_bytes();

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(
            matches!(r.walk(), Err(ReadError::PathTooLong { limit: 4096 })),
            "a walk that would build a path past the bound stops instead"
        );
    }

    #[test]
    fn a_symlink_target_is_bounded_by_what_a_path_can_be() {
        // A slow symlink falls through to a whole-file read, which trusts `i_size` — so a
        // crafted size made one link allocate whatever it claimed, and a symlink's size is
        // read at 32 bits, which is four gibibytes per link. `resolve` already applied the
        // right ceiling in the one place it looked; every other caller of `read_symlink`
        // did not, and `FsTree::link_target` is on that list, so every sink was too.
        //
        // A target has a structural ceiling a regular file's contents do not: no path this
        // or any other kernel resolves is longer than `PATH_MAX`.
        let time = Timestamp::from_secs(1_700_000_000);
        // Long enough to need a block of its own, which is what makes it a slow symlink.
        let src = TreeBuilder::new().symlink(
            b"/link".to_vec(),
            vec![b'a'; 200],
            Metadata::new(0o777, time),
        );
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();

        let number = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (number, inode) = r.lookup_no_follow(b"/link").unwrap();
            assert_eq!(r.read_symlink(&inode).unwrap().len(), 200);
            number
        };

        // `i_size` at 400 MiB, which is what the read would have allocated.
        let at = inode_offset(&bytes, number);
        crate::ondisk::put_u32(&mut bytes[at..], 4, 400 << 20);
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (_, inode) = r.lookup_no_follow(b"/link").unwrap();
        assert!(
            matches!(
                r.read_symlink(&inode),
                Err(ReadError::FileTooLarge { limit: 4096, .. })
            ),
            "a target longer than a path can be is refused before it is read"
        );
    }

    #[test]
    fn the_shared_frame_reads_bytes_only_from_a_regular_file() {
        // A directory and a slow symlink both map data blocks, which hold entries and a
        // target rather than file contents. The shared frame's contract is that a node which
        // is not a regular file yields nothing, so a sink asking for bytes gets the same
        // nothing whichever family it drains.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/d".to_vec(), m(0o755))
            .file(b"/d/f".to_vec(), b"contents".to_vec(), m(0o644))
            .symlink(b"/slow".to_vec(), vec![b'a'; 200], m(0o777))
            .fifo(b"/pipe".to_vec(), m(0o644));
        let bytes = format(src, 16 * MIB, opts()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let mut buf = [0u8; 4096];
        for path in [&b"/d"[..], b"/slow", b"/pipe"] {
            let (_, inode) = r.lookup_no_follow(path).unwrap();
            let filled = <Reader<_> as FsTree>::read_bytes(&mut r, &inode, 0, &mut buf).unwrap();
            assert_eq!(
                filled,
                0,
                "{} yields no bytes",
                String::from_utf8_lossy(path)
            );
        }
        let (_, file) = r.lookup_no_follow(b"/d/f").unwrap();
        let filled = <Reader<_> as FsTree>::read_bytes(&mut r, &file, 0, &mut buf).unwrap();
        assert_eq!(&buf[..filled], b"contents");
    }

    #[cfg(feature = "tar")]
    #[test]
    fn a_file_the_image_cannot_read_stops_an_archive_as_the_images_failure() {
        // A file's bytes reach the archive through a `Read`, whose only failure is an I/O
        // error. The reader's own verdict has to survive that, or a damaged image written out
        // as an archive reads as a destination that could not be written — which is what an
        // extraction to a directory of the same image does not say.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(
            b"/f".to_vec(),
            vec![7u8; 10_000],
            Metadata::new(0o644, time),
        );
        let mut bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.lookup_no_follow(b"/f").unwrap().0
        };
        // The magic of the extent header at the head of `i_block`.
        let at = inode_offset(&bytes, number) + 40;
        bytes[at] ^= 0xff;

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let err = crate::ArchiveSink::new(Vec::new())
            .write_tree(&mut r)
            .unwrap_err();
        assert!(
            matches!(err, crate::ArchiveError::Read(TreeError::Malformed { .. })),
            "{err:?}"
        );
    }

    #[test]
    fn a_file_read_is_capped_only_where_a_caller_asks() {
        // `read_data` trusts `i_size`, because a sparse file's logical size legitimately
        // exceeds the blocks behind it. A caller reading an image it does not trust caps
        // it explicitly.
        let source = TreeBuilder::new().file(
            b"/f".to_vec(),
            vec![7u8; 8192],
            Metadata::new(0o644, Timestamp::from_secs(0)),
        );
        let image = format(source, 64 * MIB, opts()).unwrap();
        let bytes = image.into_bytes();

        let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &OpenOptions::new()).unwrap();
        let (_, inode) = r.lookup(b"/f").unwrap();
        assert_eq!(r.read_data(&inode).unwrap().len(), 8192);

        // Over the cap the read is refused, and the error carries both numbers a caller
        // acts on. A hundred bytes of an eight-kilobyte file returned as `Ok` would be
        // indistinguishable from a hundred-byte file — the silent loss the walk's own
        // bound exists to avoid, one object down.
        let mut capped = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().limits(Limits::new().max_file_bytes(100)),
        )
        .unwrap();
        let (_, inode) = capped.lookup(b"/f").unwrap();
        assert!(matches!(
            capped.read_data(&inode),
            Err(ReadError::FileTooLarge {
                size: 8192,
                limit: 100
            })
        ));
        // Streaming the same file is bounded the same way: the cap expresses distrust of
        // the declared size, not a memory bound, so it is not escaped by not holding the
        // bytes.
        let mut sink = Vec::new();
        assert!(matches!(
            capped.read_data_to(&inode, &mut sink),
            Err(ReadError::FileTooLarge { .. })
        ));
        assert!(sink.is_empty(), "nothing is written before the refusal");

        // A ranged read is bounded by the buffer the caller supplies, so the cap does not
        // apply to it: this is the way to read part of a file deliberately, and the count
        // it returns is what makes the partial read representable.
        let mut buf = [0u8; 100];
        assert_eq!(capped.read_into(&inode, 0, &mut buf).unwrap(), 100);
        assert_eq!(buf, [7u8; 100]);
    }

    #[test]
    fn a_capped_read_never_maps_the_claim_behind_it() {
        // The cap is asked for by a caller reading an image it does not trust, so the
        // image it has to hold against is the crafted one. A size field claiming sixteen
        // terabytes on a 64 MiB image implies a map of 2^32 logical blocks — eight bytes
        // each, thirty-four gigabytes — so a cap that let the read begin and truncated
        // afterwards would allocate that before returning anything.
        //
        // What proves nothing was mapped is that this completes: the size is checked
        // before a block of map exists.
        const CLAIM: u64 = 1 << 44; // sixteen terabytes, on a 64 MiB image
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        craft_extent_inode(&mut bytes, 12, 0o100600, 1, 4, 2000, CLAIM);

        for cap in [0u64, 10, 8192] {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new()
                    .policy(ReadPolicy::Lenient)
                    .limits(Limits::new().max_file_bytes(cap)),
            )
            .unwrap();
            let inode = r.inode(12).unwrap();
            assert!(
                matches!(
                    r.read_data(&inode),
                    Err(ReadError::FileTooLarge { size: CLAIM, .. })
                ),
                "a {CLAIM}-byte claim must be refused under a {cap}-byte cap"
            );
        }

        // And a ranged read of the same inode reads the window it was asked for without
        // mapping the claim: the crafted extent covers logical block 0, so the first
        // block's bytes are readable while everything the claim adds past it is not
        // materialized at all.
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let inode = r.inode(12).unwrap();
        let mut buf = [0u8; 4096];
        assert_eq!(r.read_into(&inode, 0, &mut buf).unwrap(), 4096);
    }

    #[test]
    fn a_ranged_read_reads_the_window_it_is_given() {
        // The primitive the whole-file forms are built on, over both mappings: a window
        // anywhere in the file, holes filled as zeros, short only at the end of the file.
        // `-O ^extent` is the classic direct/indirect map, where a window deep into the
        // file is reached through the indirect blocks above it.
        for label in ["extent", "block-mapped"] {
            let mut o = opts();
            if label == "block-mapped" {
                o.feature = FeatureSet::EXT2;
            }
            // Long enough to reach single indirection under the classic map (12 direct
            // blocks = 48 KiB at a 4 KiB block), with a recognizable byte per block.
            let mut contents = Vec::new();
            for block in 0..20u8 {
                contents.extend(std::iter::repeat_n(block, 4096));
            }
            let source = TreeBuilder::new().file(
                b"/f".to_vec(),
                contents.clone(),
                Metadata::new(0o644, Timestamp::from_secs(0)),
            );
            let image = format(source, 64 * MIB, o).unwrap();
            let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
            let (_, inode) = r.lookup(b"/f").unwrap();

            // A whole-file read returns the whole file.
            assert_eq!(
                r.read_data(&inode).unwrap(),
                contents,
                "{label}: whole file"
            );

            // A window crossing a block boundary, and one past the direct blocks.
            for (offset, len) in [
                (0usize, 10usize),
                (4090, 12),
                (65536, 8192),
                (4096 * 19, 4096),
            ] {
                let mut buf = vec![0u8; len];
                let filled = r.read_into(&inode, offset as u64, &mut buf).unwrap();
                assert_eq!(filled, len, "{label}: {len} bytes at {offset}");
                assert_eq!(&buf[..filled], &contents[offset..offset + len]);
            }

            // A read at the end is short rather than an error, and one past the end reads
            // nothing: that is how a caller knows it reached the end rather than a bound.
            let mut buf = vec![0u8; 4096];
            let filled = r
                .read_into(&inode, contents.len() as u64 - 10, &mut buf)
                .unwrap();
            assert_eq!(filled, 10, "{label}: a read at the end is short");
            assert_eq!(
                r.read_into(&inode, contents.len() as u64, &mut buf)
                    .unwrap(),
                0,
                "{label}: a read past the end fills nothing"
            );

            // Streaming yields the same bytes as holding them, which is the property that
            // lets a caller choose by memory rather than by fidelity.
            let mut sink = Vec::new();
            assert_eq!(
                r.read_data_to(&inode, &mut sink).unwrap(),
                contents.len() as u64
            );
            assert_eq!(sink, contents, "{label}: streamed bytes");
        }
    }

    #[test]
    fn a_ranged_read_of_a_sparse_file_reads_holes_as_zeros() {
        // A hole reads as zeros without occupying a block, at any offset and at any level
        // of the classic map — and a windowed read must fill the caller's buffer with them
        // rather than leave whatever it held. The hole here is the whole file: an inode
        // whose size claims blocks its mapping never names.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        // A size of four blocks over a one-block extent at logical block 0: blocks 1..4
        // are a hole the tree does not name.
        craft_extent_inode(&mut bytes, 12, 0o100600, 1, 4, 2000, 4 * 4096);
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let inode = r.inode(12).unwrap();

        let mut buf = vec![0xffu8; 8192];
        let filled = r.read_into(&inode, 4096, &mut buf).unwrap();
        assert_eq!(filled, 8192);
        assert!(
            buf.iter().all(|&b| b == 0),
            "a hole reads as zeros, overwriting the buffer's previous contents"
        );
    }

    #[test]
    fn a_walk_with_visits_every_name_without_gathering_them() {
        // The callback form and the gathering form describe the same tree in the same
        // order; what differs is only whether the entries are held. Comparing the two is
        // what keeps them from drifting.
        let time = Timestamp::from_secs(0);
        let source = TreeBuilder::new()
            .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/etc/hostname".to_vec(),
                b"host\n".to_vec(),
                Metadata::new(0o644, time),
            )
            .directory(b"/usr".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/usr/x".to_vec(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            );
        let image = format(source, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let gathered: Vec<Vec<u8>> = r.walk().unwrap().into_iter().map(|e| e.path).collect();
        let mut streamed = Vec::new();
        // The reader is handed to the callback, so an entry's contents are readable as it
        // is reached — which is what makes a fixed-memory pass over a whole tree possible.
        let mut bytes_seen = 0u64;
        r.walk_with::<ReadError>(|reader, entry| {
            if entry.inode.mode & 0o170000 == 0o100000 {
                bytes_seen += reader.read_data(&entry.inode)?.len() as u64;
            }
            streamed.push(entry.path);
            Ok(())
        })
        .unwrap();
        assert_eq!(streamed, gathered);
        assert_eq!(bytes_seen, 6, "hostname's five bytes and x's one");

        // An error the callback returns stops the walk and comes back unchanged, so a
        // consumer's own failure is never reported as a fault in the image.
        let mut count = 0usize;
        let stopped = r.walk_with::<ReadError>(|_, _| {
            count += 1;
            if count == 2 {
                return Err(ReadError::BadJournal);
            }
            Ok(())
        });
        assert!(matches!(stopped, Err(ReadError::BadJournal)));
        assert_eq!(count, 2, "the walk stops at the failing entry");

        // The entry bound applies to the callback form too, so a hostile image cannot
        // drive an unbounded number of calls.
        let mut capped = Reader::open_with(
            std::io::Cursor::new(image.as_bytes()),
            &OpenOptions::new().limits(Limits::new().max_walk_entries(2)),
        )
        .unwrap();
        assert!(matches!(
            capped.walk_with::<ReadError>(|_, _| Ok(())),
            Err(ReadError::WalkTooLarge { limit: 2 })
        ));
    }

    #[test]
    fn a_named_seed_overrides_the_one_the_image_implies() {
        // An image whose UUID was changed after it was written carries checksums computed
        // from the old seed. Naming that seed is what lets it be verified at all; naming
        // the wrong one makes every checksum fail, which is what proves the override is
        // the value actually used.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let bytes = image.into_bytes();

        let mut own = Reader::open_with(std::io::Cursor::new(&bytes), &OpenOptions::new()).unwrap();
        own.verify_checksums()
            .expect("the image verifies against its own seed");

        let mut wrong = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().csum_seed(0xdead_beef),
        )
        .unwrap();
        assert!(
            matches!(
                wrong.verify_checksums(),
                Err(ReadError::ChecksumMismatch { .. })
            ),
            "a seed the image's checksums were not computed from must not verify"
        );
    }

    #[test]
    fn the_journal_and_orphan_file_are_read_within_the_image_they_claim_to_be_in() {
        // Two structures a scan reaches by name out of the superblock rather than through
        // the inode walk: the journal, of which it reads the first block, and the orphan
        // file, of which it reads every one. Both are regular files, whose size fields
        // reach past thirty-two bits — so a crafted size claims terabytes of blocks, and a
        // reader that materialized a map from that claim would allocate one entry per
        // block claimed before looking at anything.
        //
        // The journal's map is built to the one block wanted; the orphan file's claim is
        // measured against the blocks the image has, and a file that cannot fit is
        // reported malformed. Neither costs memory in proportion to the claim, which is
        // what this test is: it completes.
        const CLAIM: u64 = 1 << 44; // sixteen terabytes, on a 64 MiB image
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();
        craft_extent_inode(&mut bytes, 8, 0o100600, 1, 4, 2000, CLAIM);
        craft_extent_inode(&mut bytes, 12, 0o100600, 1, 4, 2000, CLAIM);

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert_eq!(r.superblock().journal_inum, 8);
        assert_eq!(r.superblock().orphan_file_inum, 12);
        let report = r.scan();

        // The orphan file is reported malformed rather than walked.
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Orphan),
            "the orphan file's claim is faulted: {}",
            report.to_report().to_table()
        );
        // The journal's first block is read, and it holds no journal superblock.
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Journal),
            "the journal's first block is judged: {}",
            report.to_report().to_table()
        );
        // Reading the journal directly is likewise bounded, and reaches the same verdict.
        assert!(matches!(
            r.journal_superblock(),
            Err(ReadError::Parse(_) | ReadError::BadJournal)
        ));
    }

    #[test]
    fn flags_an_attribute_block_without_the_ext_attr_feature() {
        // `ext_attr` is what says a filesystem holds attributes at all. An inode naming an
        // attribute block on a superblock without it is the incoherence `e2fsck` reports
        // as "i_file_acl for inode N is B, should be zero": the feature word denies the
        // block the pointer claims, so the reader cannot vouch for what that block holds.
        let time = Timestamp::from_secs(1_700_000_000);
        // A value too large for the inline region spills to a block, which is what puts a
        // block number in `i_file_acl`.
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), b"data".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.big".to_vec(), vec![0xAB; 2000]);
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap();
            assert!(r.feature().has_ext_attr());
            assert!(
                r.scan().is_clean(),
                "the image is coherent while the feature stands"
            );
        }

        // Clear `ext_attr` (compat 0x08) while the inode keeps its attribute block.
        bytes[1024 + 0x5c] &= !0x08;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert!(!r.feature().has_ext_attr());
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Xattr && a.detail.contains("attribute block"))
            .unwrap_or_else(|| panic!("the orphaned attribute block is flagged: {report:?}"));
        assert_eq!(found.severity, Severity::Structural);
        // The anomaly locates both ends of the disagreement: the inode and the block.
        assert!(found.location.inode.is_some() && found.location.block.is_some());
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    #[test]
    fn flags_a_large_regular_file_without_the_large_file_feature() {
        // A regular file of 2 GiB or more is what `large_file` describes, and the resize
        // inode at a 4096-byte block is such a file — 4 GiB of declared classic-map reach.
        // Clearing the feature is the incoherence `e2fsck` reports as "filesystem contains
        // large files, but lacks LARGE_FILE flag in superblock".
        let mut bytes = format(TreeBuilder::new(), 64 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();

        {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap();
            assert!(r.feature().has_large_file());
            assert!(r.scan().is_clean());
        }

        // Clear `large_file` (ro_compat 0x02, at superblock offset 0x64).
        bytes[1024 + 0x64] &= !0x02;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert!(!r.feature().has_large_file());
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.detail.contains("regular file"))
            .unwrap_or_else(|| panic!("the large file is flagged: {report:?}"));
        assert_eq!(found.severity, Severity::Conformance);
        assert_eq!(found.category, Category::Inode);
        assert_eq!(
            found.location.inode,
            Some(7),
            "the resize inode is the file that reaches the bound"
        );
        // The directories the image holds are far smaller than the bound, and the bound is
        // on regular files regardless — so exactly one inode is named.
        assert_eq!(
            report
                .anomalies()
                .iter()
                .filter(|a| a.detail.contains("regular file"))
                .count(),
            1
        );
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    #[test]
    fn flags_an_indexed_directory_without_the_dir_index_feature() {
        // A directory carrying the hash-index flag on a superblock without `dir_index` is
        // the incoherence `e2fsck` reports as "inode N has INDEX_FL flag set on filesystem
        // without htree support". The directory still reads linearly, so it is a
        // conformance deviation rather than a structural one.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        for i in 0..600u32 {
            let name = format!("/d/entry-{i:04}-padded-out-to-force-an-index").into_bytes();
            src = src.file(name, Vec::new(), Metadata::new(0o644, time));
        }
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap();
            assert!(r.feature().has_dir_index());
            let (_, dir) = r.lookup(b"/d").expect("the directory");
            assert!(
                dir.flags.contains(InodeFlags::INDEX),
                "the directory is large enough to be indexed"
            );
            assert!(r.scan().is_clean());
        }

        // Clear `dir_index` (compat 0x20) while the directory keeps its index flag.
        bytes[1024 + 0x5c] &= !0x20;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert!(!r.feature().has_dir_index());
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.detail.contains("hash-indexed"))
            .unwrap_or_else(|| panic!("the unadvertised index is flagged: {report:?}"));
        assert_eq!(found.severity, Severity::Conformance);
        assert_eq!(found.category, Category::Directory);
        assert!(found.location.inode.is_some());
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    #[test]
    fn flags_the_hash_index_flag_on_something_that_is_not_a_directory() {
        // The flag describes how a *directory's* blocks are organized, so on a regular file
        // it means nothing — the incoherence `e2fsck` reports as "inode N has INDEX_FL flag
        // set but is not a directory". It is a different fault from a directory whose flag
        // the feature words deny, and reporting that one here would describe a regular file
        // as a hash-indexed directory.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), b"data".to_vec(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        let (number, _) = {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap();
            assert!(r.feature().has_dir_index());
            assert!(r.scan().is_clean());
            r.lookup(b"/f").expect("the file")
        };

        // Set INDEX_FL (0x1000) in the file's `i_flags`, at offset 0x20 of the inode.
        let at = inode_offset(&bytes, number) + 0x20;
        bytes[at + 1] |= 0x10;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let file = r.inode(number).unwrap();
        assert!(file.flags.contains(InodeFlags::INDEX));
        let report = r.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.detail.contains("not a directory"))
            .unwrap_or_else(|| panic!("the flag on a non-directory is flagged: {report:?}"));
        assert_eq!(found.severity, Severity::Conformance);
        assert_eq!(found.category, Category::Inode);
        assert_eq!(found.location.inode, Some(number));
        // And not the directory rule: the feature stands, and this is not a directory.
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("does not enable the dir_index feature")),
            "a regular file was described as a hash-indexed directory: {report:?}"
        );

        // Clearing `dir_index` (compat 0x20) does not add the directory rule either: that
        // rule is about a directory, and the two faults stay distinct.
        bytes[1024 + 0x5c] &= !0x20;
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let report = r.scan();
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("does not enable the dir_index feature")),
            "{report:?}"
        );
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.detail.contains("not a directory"))
        );
    }

    #[test]
    fn the_dirent_bound_is_the_shortest_record_the_format_encodes() {
        // `MIN_DIRENT_LEN` and `min_rec_len` spell the same rule — an eight-byte header
        // plus a name, rounded up to four — in two places, because the bound divides a
        // `u64` and the rule's function is not `const`. Holding them equal is what keeps a
        // change to the header or the alignment from moving one and not the other.
        assert_eq!(MIN_DIRENT_LEN, u64::from(crate::ondisk::min_rec_len(1)));
        // And it really is the floor: a zero-length name is not a record a filesystem
        // holds, and every longer name costs more.
        assert!(MIN_DIRENT_LEN <= u64::from(crate::ondisk::min_rec_len(255)));
    }

    #[test]
    fn flags_metadata_outside_its_group_without_flex_bg() {
        // With `flex_bg` off, each group's bitmaps and inode table must lie within the
        // group. This image is physically a flex one — group 1's metadata is packed into
        // group 0 — so clearing the `flex_bg` bit makes that packing illegal, exactly the
        // corruption `e2fsck` reports as "bitmap for group 1 is not in group". Two groups
        // at 4 KiB blocks, checksums off so the edit stands alone.
        let image = format(TreeBuilder::new(), 256 * MIB, opts_no_csum()).unwrap();
        let mut bytes = image.into_bytes();

        // Flex layout packs the later groups' metadata into group 0, so with flex_bg on
        // the image scans clean: the placement rule does not apply.
        {
            let mut r = Reader::open_with(
                std::io::Cursor::new(&bytes),
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap();
            assert!(r.feature().has_flex_bg());
            assert!(
                r.scan().is_clean(),
                "a flex image places metadata legally: {:?}",
                r.scan().anomalies()
            );
        }

        // Clear the flex_bg bit (0x200, bit 9) in the `incompat` word.
        bytes[1024 + 0x60 + 1] &= !0x02;

        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert!(!r.feature().has_flex_bg());
        let report = r.scan();

        let outside: Vec<&Anomaly> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("outside the group"))
            .collect();
        assert!(
            !outside.is_empty(),
            "the packed metadata is now out of place: {report:?}"
        );
        // Group 1's block bitmap sits in group 0, so it is named against group 1 and is a
        // structural bitmap anomaly.
        assert!(
            outside.iter().any(|a| {
                a.location.group == Some(1)
                    && a.category == Category::Bitmap
                    && a.severity == Severity::Structural
            }),
            "group 1's bitmap is flagged as outside its group: {report:?}"
        );
        assert!(report.has_fatal(ReadPolicy::Strict));
    }

    #[test]
    fn scan_collects_multiple_anomalies_and_renders_a_table() {
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(
            b"/hostname".to_vec(),
            b"ferrosys\n".to_vec(),
            Metadata::new(0o644, time),
        );
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        // Corrupt two independent checksum-covered regions: a superblock field and a
        // byte of the root inode. A fail-fast read stops at the first; the scan
        // reports both.
        let root_off = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.group_descriptor(0).unwrap().inode_table as usize * 4096 + 256
        };
        let mut corrupt = bytes.clone();
        corrupt[1024 + 0x30] ^= 0xff; // s_wtime, covered by the superblock checksum
        corrupt[root_off] ^= 0xff; // a byte of the root inode

        // A strict open stops at the first, which is the superblock's.
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&corrupt)),
            Err(ReadError::ChecksumMismatch {
                object: "superblock",
                ..
            })
        ));
        let mut r = leniently(&corrupt);
        let report = r.scan();

        // Both corruptions are reported, each an integrity anomaly located to its
        // object; the scan collected rather than stopping at the first.
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Superblock && a.severity == Severity::Integrity)
        );
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Inode
                    && a.severity == Severity::Integrity
                    && a.location.inode == Some(2))
        );
        assert!(report.anomalies().len() >= 2);
        assert_eq!(report.worst_severity(), Some(Severity::Integrity));

        // The scan rejects nothing; a strict policy applied to the report would.
        assert!(report.has_fatal(ReadPolicy::Strict));
        assert!(!report.has_fatal(ReadPolicy::Lenient));

        // The table has a header and one row per anomaly, carrying the located inode.
        let table = report.to_report().to_table();
        let mut lines = table.lines();
        let header = lines.next().unwrap();
        assert!(header.starts_with("SEVERITY"));
        assert!(
            header.contains("CATEGORY") && header.contains("LOCATION") && header.contains("DETAIL")
        );
        assert_eq!(lines.count(), report.anomalies().len());
        assert!(table.contains("integrity"));
        assert!(table.contains("inode 2"));
    }

    #[test]
    fn scan_files_an_out_of_range_extent_against_the_extent_tree() {
        // An extent leaf that names a block outside the filesystem is the canonical
        // extent corruption. The anomaly must be filed against the extent tree that
        // named the block, located to the inode and the bad block — not the superblock,
        // which is intact.
        let time = Timestamp::from_secs(1_700_000_000);
        let src =
            TreeBuilder::new().file(b"/f".to_vec(), vec![0x42; 4096], Metadata::new(0o644, time));
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let (ino, inode_off) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (n, _) = r.lookup(b"/f").expect("lookup /f");
            let isize = r.superblock().inode_size as usize;
            let table = r.group_descriptor(0).unwrap().inode_table as usize;
            (n, table * 4096 + (n as usize - 1) * isize)
        };
        // ee_start_lo sits at inode offset 0x3c: i_block (0x28), past the twelve-byte
        // extent header and the entry's first eight bytes.
        let bogus = 0x00ff_ffffu32; // far past a 64 MiB, 4 KiB-block filesystem
        let mut corrupt = bytes.clone();
        corrupt[inode_off + 0x3c..inode_off + 0x40].copy_from_slice(&bogus.to_le_bytes());

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        let report = r.scan();
        let extent = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::ExtentTree)
            .expect("an out-of-range extent is filed against the extent tree");
        assert_eq!(extent.location.inode, Some(ino));
        assert_eq!(extent.location.block, Some(u64::from(bogus)));
        assert_eq!(extent.severity, Severity::Structural);
        // The stray block is not blamed on the superblock, which the scan finds intact.
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Superblock),
            "the out-of-range block was mis-filed against the superblock"
        );
    }

    #[test]
    fn scan_files_an_out_of_range_bitmap_block_against_the_bitmap() {
        // A group descriptor naming a block bitmap outside the filesystem is a bitmap
        // fault, not a superblock one: the out-of-range block reference is filed against
        // the bitmap subsystem the descriptor named it for, located to the group and the
        // stray block. Reverting the scan site to the bare projection files it under the
        // superblock, which is intact.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        // Group 0's descriptor sits at the start of the descriptor table (block 1 for a
        // 4 KiB-block filesystem with first_data_block 0); its bg_block_bitmap_lo is the
        // descriptor's first field.
        let desc_off = 4096;
        let bogus = 0x00ff_ffffu32; // far past a 64 MiB, 4 KiB-block filesystem
        let mut corrupt = bytes.clone();
        corrupt[desc_off..desc_off + 4].copy_from_slice(&bogus.to_le_bytes());

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        let report = r.scan();
        let bitmap = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Bitmap && a.location.block == Some(u64::from(bogus)))
            .expect("an out-of-range bitmap block is filed against the bitmap");
        assert_eq!(bitmap.location.group, Some(0));
        assert_eq!(bitmap.severity, Severity::Structural);
        // The stray block is not blamed on the superblock. The corrupt descriptor still
        // fails its own checksum — that is a group-descriptor anomaly, correctly typed.
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Superblock),
            "the out-of-range bitmap block was mis-filed against the superblock"
        );
    }

    #[test]
    fn scan_files_an_out_of_range_xattr_block_against_the_attribute_block() {
        // An inode whose external-attribute pointer names a block outside the filesystem
        // is an attribute-block fault, not a superblock one. Reverting the scan site to
        // the bare projection files it under the superblock, which is intact.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(b"/f".to_vec(), Vec::new(), Metadata::new(0o644, time));
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let (ino, inode_off) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (n, _) = r.lookup(b"/f").expect("lookup /f");
            let isize = r.superblock().inode_size as usize;
            let table = r.group_descriptor(0).unwrap().inode_table as usize;
            (n, table * 4096 + (n as usize - 1) * isize)
        };
        // i_file_acl_lo sits at inode offset 0x68; the high half (0x76) stays zero, so the
        // pointer is the low word alone.
        let bogus = 0x00ff_ffffu32;
        let mut corrupt = bytes.clone();
        corrupt[inode_off + 0x68..inode_off + 0x6c].copy_from_slice(&bogus.to_le_bytes());

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        let report = r.scan();
        let xattr = report
            .anomalies()
            .iter()
            .find(|a| a.category == Category::Xattr && a.location.block == Some(u64::from(bogus)))
            .expect("an out-of-range xattr block is filed against the attribute block");
        assert_eq!(xattr.location.inode, Some(ino));
        assert!(
            !report
                .anomalies()
                .iter()
                .any(|a| a.category == Category::Superblock),
            "the out-of-range xattr block was mis-filed against the superblock"
        );
    }

    /// An image holding `/f` with one attribute spilled to a block, the inode's number, and
    /// the byte offset of that block. Checksums are off, so what a mutation of the block
    /// disagrees with is the format and no checksum.
    fn spilled_attribute_fixture() -> (Vec<u8>, u32, usize) {
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), Vec::new(), Metadata::new(0o644, time))
            .xattr(b"user.big".to_vec(), vec![b'A'; 300]);
        let bytes = format(src, 16 * MIB, opts_no_csum()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let (ino, inode) = r.lookup(b"/f").expect("lookup /f");
        assert_ne!(inode.file_acl, 0, "the attribute spilled to a block");
        assert_eq!(r.xattrs(&inode).unwrap().len(), 1);
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
        let at = usize::try_from(inode.file_acl).unwrap() * 4096;
        (bytes, ino, at)
    }

    #[test]
    fn a_scan_names_an_attribute_region_a_read_refuses() {
        // Each mutation is one a read of the inode's attributes refuses. On an image
        // carrying no checksum, the scan's own walk of the region is what names it.
        let (pristine, ino, at) = spilled_attribute_fixture();
        let inode_off = inode_offset(&pristine, ino);
        type Mutation<'a> = (&'a str, &'a dyn Fn(&mut Vec<u8>));
        let mutations: [Mutation<'_>; 4] = [
            ("the block's magic", &|b| b[at..at + 4].fill(0)),
            // i_file_acl_lo is at inode offset 0x68.
            ("a block the filesystem lacks", &|b| {
                b[inode_off + 0x68..inode_off + 0x6c]
                    .copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
            }),
            // The first entry begins after the 32-byte header: e_value_offs at +2,
            // e_value_size at +8.
            ("a value offset past the block", &|b| {
                b[at + 34..at + 36].copy_from_slice(&4090u16.to_le_bytes());
            }),
            ("a value longer than the block", &|b| {
                b[at + 40..at + 44].copy_from_slice(&5000u32.to_le_bytes());
            }),
        ];
        for (what, mutate) in mutations {
            let mut bytes = pristine.clone();
            mutate(&mut bytes);
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let inode = r.inode(ino).unwrap();
            assert!(
                r.xattrs(&inode).is_err(),
                "{what}: a read of the attributes is refused"
            );
            let report = r.scan();
            let named: Vec<_> = report
                .anomalies()
                .iter()
                .filter(|a| a.category == Category::Xattr && a.location.inode == Some(ino))
                .collect();
            assert_eq!(
                named.len(),
                1,
                "{what}: named once against the inode: {:?}",
                report.anomalies()
            );
            assert_eq!(named[0].severity, Severity::Structural, "{what}");
        }
    }

    #[test]
    fn a_checksummed_scan_names_an_unreachable_attribute_block_once() {
        // The checksum pass reads the same block the region walk does, and a block neither
        // can fetch is one finding.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(b"/f".to_vec(), Vec::new(), Metadata::new(0o644, time));
        let mut bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();
        let ino = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            r.lookup(b"/f").expect("lookup /f").0
        };
        let inode_off = inode_offset(&bytes, ino);
        bytes[inode_off + 0x68..inode_off + 0x6c].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let report = r.scan();
        let named = report
            .anomalies()
            .iter()
            .filter(|a| a.location.block == Some(0x00ff_ffff))
            .count();
        assert_eq!(named, 1, "{:?}", report.anomalies());
    }

    #[test]
    fn a_scan_names_an_attribute_stored_under_no_namespace_index() {
        // e_name_index is the second byte of an entry. Index 0 is the index of no
        // namespace: the attribute reads back under the name it stores, and the scan says
        // the form is one this crate does not write.
        let (mut bytes, ino, at) = spilled_attribute_fixture();
        assert_eq!(
            bytes[at + 33],
            1,
            "the fixture's entry is under the user index"
        );
        bytes[at + 33] = 0;
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(ino).unwrap();
        let read = r.xattrs(&inode).unwrap();
        assert_eq!(read[0].name, b"big");
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.category == Category::Xattr)
            .collect();
        assert_eq!(named.len(), 1, "{:?}", report.anomalies());
        assert_eq!(named[0].severity, Severity::Conformance);
        assert_eq!(named[0].location.inode, Some(ino));
        assert!(named[0].detail.contains("big"), "{}", named[0].detail);
    }

    #[test]
    fn scan_collects_both_bitmap_faults_in_one_group() {
        // A group whose block bitmap and inode bitmap both fail their checksum yields two
        // anomalies, not one: scan collects every fault within an object rather than
        // stopping at the first. What else the damaged bits say is reported beside them.
        let bytes = format(TreeBuilder::new(), 64 * MIB, opts())
            .unwrap()
            .into_bytes();
        let (block_bmp, inode_bmp) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let d = r.group_descriptor(0).unwrap();
            (d.block_bitmap, d.inode_bitmap)
        };
        // A byte of each bitmap, inside the region the descriptor's checksum covers.
        let mut corrupt = bytes.clone();
        corrupt[block_bmp as usize * 4096] ^= 0xff;
        corrupt[inode_bmp as usize * 4096] ^= 0xff;

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        let report = r.scan();
        let bitmap_faults = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("bitmap 0 checksum mismatch"))
            .count();
        assert_eq!(
            bitmap_faults,
            2,
            "both bitmaps of the group fault, so both are reported, got {:?}",
            report.anomalies()
        );
    }

    #[test]
    fn a_scan_names_whichever_structure_block_a_bitmap_marks_free() {
        // Two groups of 1 KiB blocks, whose bits number the blocks from one. Each block of each
        // structure in turn is marked free, with the group's count agreeing, so its bit is the
        // one thing that says so. The scan reads each inode bitmap once.
        let mut options = opts_ext2();
        options.feature = options.feature.with_block_size(1024);
        let image = format(TreeBuilder::new(), 12 * MIB, options)
            .unwrap()
            .into_bytes();
        let (source, reads) = Counting::new(image.clone());
        let mut r = Reader::open(source).unwrap();
        assert_eq!(r.group_count(), 2);
        reads.borrow_mut().clear();
        assert!(r.scan().is_clean());
        for g in 0..2 {
            let desc = r.group_descriptor(g).unwrap();
            let at = desc.inode_bitmap * 1024;
            let read = reads.borrow().iter().filter(|read| read.0 == at).count();
            assert_eq!(read, 1, "group {g}");
            let first = 1 + u64::from(g) * 8192;
            for block in r.group_structures(g, &desc).into_iter().flatten() {
                let mut bytes = image.clone();
                let bit = (block - first) as usize;
                bytes[desc.block_bitmap as usize * 1024 + bit / 8] &= !(1 << (bit % 8));
                let count = 2048 + g as usize * 32 + 12;
                let free = get_u16(&bytes, count) + 1;
                put_u16(&mut bytes, count, free);
                let report = Reader::open(std::io::Cursor::new(&bytes)).unwrap().scan();
                let fault = ReadError::StructureMarkedFree {
                    what: "block",
                    index: block,
                };
                let named: Vec<_> = report.anomalies().iter().map(|a| &a.detail).collect();
                assert_eq!(named, [&fault.to_string()], "{block}");
            }
        }
    }

    #[test]
    fn a_scan_holds_the_bitmaps_to_what_is_in_use() {
        // What a driver allocates from. Nothing else in a filesystem without checksums
        // disagrees with a bitmap that marks free what is in use, and a driver mounting one
        // writes over it, so the scan holds each bitmap to the count its descriptor records,
        // to the filesystem's own structures, and to the bits past the group's last.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        for options in [opts_no_csum(), opts_ext2()] {
            let source = TreeBuilder::new().file(b"/f".to_vec(), vec![7; 40_000], m);
            let image = format(source, 16 * MIB, options).unwrap().into_bytes();
            let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            let desc = r.group_descriptor(0).unwrap();
            let per_group = r.superblock().inodes_per_group;
            let block_bitmap = desc.block_bitmap as usize * 4096;
            let inode_bitmap = desc.inode_bitmap as usize * 4096;
            // The descriptor table is the block after the superblock's, and its first record
            // holds the free counts and the directory count at 12, 14 and 16, and at 28 the
            // inodes no driver has used, which these filesystems have no feature to say.
            let record = 4096;
            let set16 = |b: &mut [u8], at: usize, v: u32| {
                b[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
            };
            let structure = |what: &'static str, index| {
                ReadError::StructureMarkedFree { what, index }.to_string()
            };
            let count = |what, recorded, counted| {
                let group = 0;
                ReadError::GroupCount {
                    group,
                    what,
                    recorded,
                    counted,
                }
                .to_string()
            };
            let padding = |what| ReadError::BitmapPadding { group: 0, what }.to_string();
            let cases: [(Damage<'_>, Vec<String>); 9] = [
                (
                    &|b| b[block_bitmap..block_bitmap + 512].fill(0),
                    vec![
                        count("free blocks", desc.free_blocks_count, 4096),
                        structure("block", 0),
                    ],
                ),
                // The count agreeing with the damage leaves the structures to say so.
                (
                    &|b| {
                        b[block_bitmap] &= !1;
                        set16(b, record + 12, desc.free_blocks_count + 1);
                    },
                    vec![structure("block", 0)],
                ),
                (
                    &|b| b[inode_bitmap..inode_bitmap + per_group as usize / 8].fill(0),
                    vec![
                        count("free inodes", desc.free_inodes_count, per_group),
                        structure("inode", 1),
                    ],
                ),
                (
                    &|b| {
                        b[inode_bitmap] &= !0b1000;
                        set16(b, record + 14, desc.free_inodes_count + 1);
                    },
                    vec![structure("inode", 4)],
                ),
                (
                    &|b| set16(b, record + 12, desc.free_blocks_count + 1),
                    vec![count(
                        "free blocks",
                        desc.free_blocks_count + 1,
                        desc.free_blocks_count,
                    )],
                ),
                (
                    &|b| set16(b, record + 16, 9),
                    vec![count("directories", 9, desc.used_dirs_count)],
                ),
                (
                    &|b| set16(b, record + 28, 9),
                    vec![count("unused inodes", 9, 0)],
                ),
                (&|b| b[block_bitmap + 4095] = 0x7f, vec![padding("block")]),
                (&|b| b[inode_bitmap + 4095] = 0x7f, vec![padding("inode")]),
            ];
            for (damage, says) in cases {
                let mut bytes = image.clone();
                damage(&mut bytes);
                let report = leniently(&bytes).scan();
                for expected in says {
                    assert!(
                        report.anomalies().iter().any(|a| a.detail == expected),
                        "{expected}: {:?}",
                        report.anomalies()
                    );
                }
            }
        }
    }

    #[test]
    fn a_scan_names_a_structure_placed_or_mapped_over_another() {
        // A descriptor placing the block bitmap on the inode table, and a file whose first
        // block is the inode bitmap. Each reads, and what is there is something else.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new().file(b"/f".to_vec(), vec![7; 4096], m);
        let image = format(source, 16 * MIB, opts_ext2()).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
        let desc = r.group_descriptor(0).unwrap();
        let number = r.lookup(b"/f").unwrap().0;

        let mut overlaid = image.clone();
        let table = desc.inode_table as u32 + 1;
        overlaid[4096..4100].copy_from_slice(&table.to_le_bytes());
        let block = u64::from(table);
        assert!(scan_says(
            &overlaid,
            &ReadError::StructuresOverlap { block }.to_string()
        ));

        let mut mapped = image.clone();
        let at = inode_offset(&image, number) + 0x28;
        mapped[at..at + 4].copy_from_slice(&(desc.inode_bitmap as u32).to_le_bytes());
        let block = desc.inode_bitmap;
        assert!(scan_says(
            &mapped,
            &ReadError::StructureMapped { block }.to_string()
        ));
    }

    #[test]
    fn a_scan_holds_the_inodes_in_use_to_the_entries_that_name_them() {
        // `/b`'s entry pointed at `/a`'s inode, which is in use and a regular file: the entry
        // reads, and what `/b` held is in no tree. A strict walk hands out `/a` twice and has
        // nothing to say, so the scan says what is gone and what is named once too often.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .file(b"/a".to_vec(), b"a".to_vec(), m(0o644))
            .file(b"/b".to_vec(), b"b".to_vec(), m(0o644))
            .hardlink(b"/c".to_vec(), b"/a".to_vec(), m(0o644))
            .directory(b"/d".to_vec(), m(0o755))
            .directory(b"/d/e".to_vec(), m(0o755));
        let image = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
        let (a, b, d) = (
            r.lookup(b"/a").unwrap().0,
            r.lookup(b"/b").unwrap().0,
            r.lookup(b"/d").unwrap().0,
        );
        let links = |inode, recorded, found| {
            ReadError::LinkCount {
                inode,
                recorded,
                found,
            }
            .to_string()
        };

        let mut repointed = image.clone();
        let at = record_at(&image, b"/", b"b");
        repointed[at..at + 4].copy_from_slice(&a.to_le_bytes());
        Reader::open(std::io::Cursor::new(&repointed))
            .unwrap()
            .walk()
            .expect("the tree reads");
        let unreached = ReadError::UnreachedInode { inode: b }.to_string();
        assert!(scan_says(&repointed, &unreached));
        assert!(scan_says(&repointed, &links(a, 2, 3)));

        // A count is of every entry: the directory's name, its `.`, and its subdirectory's
        // `..`.
        for (inode, held) in [(a, 2u16), (d, 3)] {
            for wrong in [held - 1, held + 1, 0] {
                let mut bytes = image.clone();
                let at = inode_offset(&image, inode) + 0x1a;
                assert_eq!(get_u16(&image, at), held);
                bytes[at..at + 2].copy_from_slice(&wrong.to_le_bytes());
                let says = links(inode, wrong, u32::from(held));
                assert!(scan_says(&bytes, &says), "{says}");
            }
        }

        // A file deleted while it was open has no name and no links, and is the next mount's to
        // finish with where the superblock lists one.
        let mut deleted = image.clone();
        let at = record_at(&image, b"/", b"b");
        deleted[at..at + 4].fill(0);
        let links_at = inode_offset(&image, b) + 0x1a;
        deleted[links_at..links_at + 2].fill(0);
        assert!(scan_says(&deleted, &unreached));
        deleted[1024 + LAST_ORPHAN_OFFSET..1024 + LAST_ORPHAN_OFFSET + 4]
            .copy_from_slice(&b.to_le_bytes());
        assert!(leniently(&deleted).scan().is_clean());
    }

    #[test]
    fn a_scan_counts_the_inodes_sharing_an_attribute_block() {
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), m)
            .xattr(b"user.long".to_vec(), vec![b'v'; 300]);
        let image = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
        let block = r.lookup(b"/f").unwrap().1.file_acl;
        assert_ne!(block, 0, "the fixture spills to a block");
        let at = block as usize * 4096;
        for (word, value, says) in [
            (
                4,
                2,
                ReadError::AttributeBlockCount {
                    block,
                    recorded: 2,
                    found: 1,
                }
                .to_string(),
            ),
            (8, 2, "h_blocks".to_string()),
        ] {
            let mut bytes = image.clone();
            bytes[at + word] = value;
            assert!(scan_says(&bytes, &says), "{says}");
        }
    }

    #[test]
    fn a_scan_names_an_index_whose_shape_is_not_one() {
        // Each byte changed is one a lookup's descent follows or the pinned `e2fsck` holds to
        // one value. A read that cannot follow the index reads the directory's blocks, so every
        // name is still found, and the scan is what says the index is not one.
        let mut o = opts_no_csum();
        o.feature.block_size = 1024;
        o.grow = GrowReservation::None;
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/bigdir".to_vec(), Metadata::new(0o755, time));
        for i in 0..800u32 {
            src = src.file(big_entry(i), Vec::new(), Metadata::new(0o644, time));
        }
        let image = format(src, 64 * MIB, o).unwrap().into_bytes();
        let (root, node) = {
            let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            let dir = r.lookup(b"/bigdir").unwrap().1;
            let blocks = r.data_blocks(&dir).unwrap();
            let index = r.dir_index(&dir, &blocks).unwrap().expect("an index");
            assert_eq!(index.levels, 1, "the fixture has an interior level");
            let entries = read_dx_entries(&index.root, DX_ROOT_COUNT_OFFSET).unwrap();
            let node = blocks[entries[0].block as usize];
            (blocks[0] as usize * 1024, node as usize * 1024)
        };
        let second = node + DX_NODE_COUNT_OFFSET + DX_ENTRY_LEN;
        let cases: [(usize, &[u8], &str); 10] = [
            (root + 24, &[1], "has a root whose header is not one"),
            (root + 29, &[0], "has a root whose header is not one"),
            (
                root + 31,
                &[1],
                "has a root with a flag this reader does not know",
            ),
            (
                root + 28,
                &[4],
                "names a hash the format does not put there",
            ),
            (
                root + 28,
                &[6],
                "names a hash the format does not put there",
            ),
            (root + 30, &[3], "is deeper than the filesystem allows"),
            (
                root + 32,
                &[123, 0],
                "has a node whose room is not its block's",
            ),
            (
                root + 34,
                &[0, 0],
                "has a node whose entry count is not one",
            ),
            // The second entry of the node: its hash raised past the third's, and its block the
            // root's own.
            (
                second,
                &[0xfe, 0xff, 0xff, 0xff],
                "has a node out of hash order",
            ),
            (second + 4, &[0, 0, 0, 0], "names one block twice"),
        ];
        for (at, bytes, fault) in cases {
            let mut damaged = image.clone();
            damaged[at..at + bytes.len()].copy_from_slice(bytes);
            let says = ReadError::BadDirectoryIndex { fault }.to_string();
            assert!(scan_says(&damaged, &says), "{fault}");
        }
        // A fault of the root's own header leaves no index to follow, and every name is found.
        let mut damaged = image.clone();
        damaged[root + 30] = 3;
        let mut r = Reader::open(std::io::Cursor::new(&damaged)).unwrap();
        for i in [0, 417, 799] {
            r.lookup(&big_entry(i)).expect("read entry by entry");
        }
    }

    #[test]
    fn a_leaf_of_no_blocks_is_refused_and_named() {
        // The leaf's length is the 16-bit word four bytes into it, after the header's twelve.
        // Read as covering nothing, the blocks it stands for would read as zeros.
        let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new().file(b"/f".to_vec(), vec![7; 4096], m);
        let mut bytes = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let number = Reader::open(std::io::Cursor::new(&bytes))
            .unwrap()
            .lookup(b"/f")
            .unwrap()
            .0;
        let at = inode_offset(&bytes, number) + 0x28 + 12 + 4;
        assert_eq!(get_u16(&bytes, at), 1);
        bytes[at] = 0;
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let inode = r.inode(number).unwrap();
        assert!(matches!(r.read_data(&inode), Err(ReadError::BadExtentTree)));
        assert!(scan_says(&bytes, &ReadError::BadExtentTree.to_string()));
    }

    #[test]
    fn an_extra_area_no_inode_has_is_refused_where_its_attributes_are_read() {
        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .file(b"/f".to_vec(), b"x".to_vec(), Metadata::new(0o644, time))
            .xattr(b"user.note".to_vec(), b"kept".to_vec());
        let image = format(source, 16 * MIB, opts_no_csum())
            .unwrap()
            .into_bytes();
        let number = Reader::open(std::io::Cursor::new(&image))
            .unwrap()
            .lookup(b"/f")
            .unwrap()
            .0;
        let at = inode_offset(&image, number) + Inode::EXTRA_ISIZE_OFFSET;
        for (size, sound) in [
            (32u16, true),
            (28, true),
            (128, true),
            (30, false),
            (132, false),
        ] {
            let mut bytes = image.clone();
            bytes[at..at + 2].copy_from_slice(&size.to_le_bytes());
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let inode = r.inode(number).unwrap();
            assert_eq!(r.xattrs(&inode).is_ok(), sound, "{size}");
            assert_eq!(scan_says(&bytes, "i_extra_isize"), !sound, "{size}");
            leniently(&bytes).xattrs(&inode).expect("a lenient read");
        }
    }

    #[test]
    fn a_scan_names_what_an_inode_says_of_itself_that_cannot_be() {
        // One file of each kind, and a word of each inode changed: a flag whose feature the
        // filesystem does not have, a second block under a link, a size on a pipe, and an extent
        // root with no room for what it holds and little more. The last is a directory whose own
        // `.` says it is a file.
        let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
        let source = TreeBuilder::new()
            .directory(b"/d".to_vec(), m(0o755))
            .file(b"/f".to_vec(), vec![7; 4096], m(0o644))
            .symlink(b"/l".to_vec(), vec![b't'; 100], m(0o777))
            .fifo(b"/p".to_vec(), m(0o644));
        let built = |options: FormatOptions| {
            let image = format(source.clone(), 16 * MIB, options)
                .unwrap()
                .into_bytes();
            let at = |path: &[u8]| {
                let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
                assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
                inode_offset(&image, r.lookup_no_follow(path).unwrap().0)
            };
            let at = [&b"/d"[..], b"/f", b"/l", b"/p"].map(at);
            (image, at)
        };
        let (flags, size, block) = (0x20, 0x04, 0x28);
        let (extents, [d, f, _, p]) = built(opts_no_csum());
        let (mapped, [.., link, _]) = built(opts_ext2());
        let spare = {
            let mut r = Reader::open(std::io::Cursor::new(&mapped)).unwrap();
            let file = r.lookup(b"/f").unwrap().1;
            get_u32(&file.block, 0)
        };
        let dot = record_at(&extents, b"/d", b".") + 7;
        let cases: [(&[u8], usize, u32, &str); 7] = [
            (
                &extents,
                d + flags,
                0x4008_0000,
                "carries the casefold flag on a filesystem without",
            ),
            (
                &extents,
                f + flags,
                0x0008_0800,
                "carries the encrypt flag on a filesystem without",
            ),
            (
                &extents,
                f + flags,
                0x1000_0000,
                "carries the inline_data flag on a filesystem without",
            ),
            (
                &mapped,
                link + block + 4,
                spare,
                "ends before a block the link maps",
            ),
            (
                &extents,
                p + size,
                9,
                "is one no device, pipe or socket has",
            ),
            // `eh_max` is the header's third word of sixteen bits, beside the depth.
            (&extents, f + block + 4, 1, "eh_max"),
            // The byte's neighbours are the record's name.
            (
                &extents,
                dot,
                get_u32(&extents, dot) & !0xff | 1,
                "records file type 1 for inode",
            ),
        ];
        for (image, at, word, says) in cases {
            let mut bytes = image.to_vec();
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
            assert!(scan_says(&bytes, says), "{says}");
        }
    }

    #[test]
    fn a_scan_names_a_value_in_a_field_that_means_nothing_there() {
        // Each word is one a read of the inode does not join to anything: the filesystem is
        // ext2, whose features define no upper half, and the node is a directory, whose size is
        // one word. A strict read takes the tree as it is, and the scan says what the checker
        // would. On ext4 the halves are the fields' own.
        let m = Metadata::new(0o755, Timestamp::from_secs(1_700_000_000));
        let built = |options: FormatOptions| {
            let source = TreeBuilder::new().directory(b"/d".to_vec(), m);
            let image = format(source, 16 * MIB, options).unwrap().into_bytes();
            let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
            assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
            let number = r.lookup(b"/d").unwrap().0;
            let at = inode_offset(&image, number);
            (image, number, at)
        };
        let (image, inode, at) = built(opts_ext2());
        for (field, offset) in [
            ("i_dtime", 0x14),
            ("i_size_high", 0x6c),
            ("i_obso_faddr", 0x70),
            ("l_i_blocks_high", 0x74),
            ("l_i_file_acl_high", 0x76),
        ] {
            let mut bytes = image.clone();
            bytes[at + offset] = 5;
            let value = 5;
            let fault = ReadError::MeaninglessField {
                inode,
                field,
                value,
            };
            assert!(scan_says(&bytes, &fault.to_string()), "{field}");
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            assert_eq!(r.walk().expect("the tree reads").len(), 2, "{field}");
        }
        let (mut bytes, _, at) = built(opts_no_csum());
        bytes[at + 0x74] = 5;
        assert!(!scan_says(&bytes, "means nothing there"));
    }

    #[test]
    fn a_superblock_field_no_read_follows_is_held_to_its_bound() {
        // Each is a word a driver or a checker acts on and this reader does not, so the scan is
        // what says it is out of range.
        let image = format(TreeBuilder::new(), 16 * MIB, opts_ext2())
            .unwrap()
            .into_bytes();
        let held = 1024;
        let half = get_u32(&image, held + 4) / 2;
        for (field, at, sound, wrong) in [
            ("s_rev_level", 0x4c, 1, 2),
            ("s_r_blocks_count", 0x08, half, half + 1),
            ("s_log_cluster_size", 0x1c, 2, 3),
            ("s_clusters_per_group", 0x24, 32768, 32767),
            ("s_journal_inum", 0xe0, 0, 8),
            ("s_journal_uuid", 0xd0, 0, 1),
        ] {
            for (value, says) in [(sound, false), (wrong, true)] {
                let mut bytes = image.clone();
                bytes[held + at..held + at + 4].copy_from_slice(&u32::to_le_bytes(value));
                assert_eq!(scan_says(&bytes, field), says, "{field} {value}");
            }
        }
        // A journal the feature word promises and nothing names.
        let mut bytes = image.clone();
        bytes[held + 0x5c] |= 4;
        assert!(scan_says(&bytes, "s_journal_inum"));
        let mut bytes = image.clone();
        bytes[held + 0xce..held + 0xd0].copy_from_slice(&1025u16.to_le_bytes());
        assert!(scan_says(&bytes, "s_reserved_gdt_blocks"));
    }

    /// A source that fails a seek past the largest offset a file has, as a host's does.
    struct FileLike<'a>(std::io::Cursor<&'a [u8]>);

    impl Read for FileLike<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Seek for FileLike<'_> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            let at = self.0.seek(pos)?;
            if at > i64::MAX as u64 {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            Ok(at)
        }
    }

    #[test]
    fn a_reference_no_file_reaches_is_out_of_range_and_no_fault_of_the_source() {
        // An offset past 2^63 is one a host refuses to seek to, which says nothing of the host:
        // the reference is past the end of the image, as a nearer one is.
        let image = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let mut r = Reader::open(FileLike(std::io::Cursor::new(&image))).unwrap();
        for offset in [image.len() as u64 - 1, 1 << 40, u64::MAX - 4096] {
            let read = r.read_home(offset, 4096);
            assert!(
                matches!(read, Err(ReadError::OutOfRange { index, .. }) if index == offset),
                "{offset}: {read:?}"
            );
        }
        r.read_home(image.len() as u64 - 4096, 4096)
            .expect("the last block");
    }

    #[test]
    fn scan_collects_multiple_faults_in_one_directory() {
        // A directory with two corrupt blocks yields two anomalies, not one: scan
        // collects every fault within the directory rather than stopping at the first.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut src = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        // Enough entries that the directory spans several blocks, so two hold names.
        for i in 0..300u32 {
            src = src.file(
                format!("/d/file-{i:04}").into_bytes(),
                Vec::new(),
                Metadata::new(0o644, time),
            );
        }
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        // The directory's first physical block (its blocks are one contiguous run) and
        // how many it spans. Logical block 0 is the index root; 1 and 2 hold entries.
        let (first, nblocks) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let (_, dir) = r.lookup(b"/d").unwrap();
            let leaves = r.extent_leaves(&dir).unwrap();
            (leaves[0].start, dir.size / 4096)
        };
        assert!(nblocks >= 3, "the directory must span several blocks");
        // A byte inside two entry blocks, within the region each tail checksum covers.
        let mut corrupt = bytes.clone();
        corrupt[(first + 1) as usize * 4096 + 40] ^= 0xff;
        corrupt[(first + 2) as usize * 4096 + 40] ^= 0xff;

        let mut r = Reader::open(std::io::Cursor::new(&corrupt)).unwrap();
        let report = r.scan();
        let dir_faults = report
            .anomalies()
            .iter()
            .filter(|a| a.category == Category::Directory)
            .count();
        assert_eq!(
            dir_faults,
            2,
            "both corrupt directory blocks are reported, got {:?}",
            report.anomalies()
        );
    }

    #[test]
    fn extent_tail_offset_follows_the_declared_capacity() {
        use crate::extent::node_capacity;
        const BS: usize = 4096;
        // A node declaring capacity `eh_max`, its magic and other fields irrelevant to
        // where the tail sits.
        let node = |eh_max: usize| {
            let mut n = vec![0u8; BS];
            put_u16(&mut n, 4, eh_max as u16); // eh_max at offset 4
            n
        };
        // A maximal node: the tail sits at the block-filling offset, exactly where the
        // old block-size derivation put it, so real images are unaffected.
        assert_eq!(
            extent_tail_offset(&node(node_capacity(BS)), BS),
            tail_offset(BS)
        );
        // A node one entry short of full: the tail moves back one entry slot, matching a
        // foreign tool that wrote a node that does not fill its block.
        assert_eq!(
            extent_tail_offset(&node(node_capacity(BS) - 1), BS),
            tail_offset(BS) - EXTENT_ENTRY_SIZE
        );
        // A capacity too large for the block is malformed: fall back to the block-filling
        // offset, which stays in bounds rather than indexing past the node.
        assert_eq!(extent_tail_offset(&node(0xffff), BS), tail_offset(BS));
    }

    #[test]
    fn an_anomaly_projects_into_the_shared_finding_frame() {
        // ext keeps its typed taxonomy; what crosses into the shared frame is the severity,
        // the family, ext's own subsystem word, the coordinates under ext's own names, and
        // — where the anomaly names a block — the byte offset that block sits at.
        let a = Anomaly {
            severity: Severity::Structural,
            category: Category::ExtentTree,
            location: Location {
                block: Some(99),
                group: None,
                inode: Some(12),
            },
            detail: "bad node".to_string(),
        };
        let f = a.to_finding(4096);
        assert_eq!(f.severity, Severity::Structural);
        assert_eq!(f.family, Family::Ext);
        assert_eq!(f.category, "extent tree");
        assert_eq!(f.offset, Some(99 * 4096));
        assert_eq!(
            f.coordinates,
            vec![
                (std::borrow::Cow::Borrowed("inode"), 12),
                (std::borrow::Cow::Borrowed("block"), 99),
            ]
        );

        // An anomaly located only by a group or an inode number has no offset: where each
        // sits depends on the layout, not on the number.
        let no_block = Anomaly {
            severity: Severity::Cosmetic,
            category: Category::Journal,
            location: Location::default(),
            detail: "x".to_string(),
        };
        let f = no_block.to_finding(4096);
        assert_eq!(f.offset, None);
        assert!(f.coordinates.is_empty());
    }

    #[test]
    fn a_block_number_no_image_could_hold_names_no_offset() {
        // A block number out of an untrusted image is whatever the bytes said, so the
        // conversion to an offset is checked: a product that does not fit is a block that
        // is not in the image, and the finding says where it is by number instead.
        let a = Anomaly {
            severity: Severity::Structural,
            category: Category::Directory,
            location: Location {
                block: Some(u64::MAX),
                ..Location::default()
            },
            detail: "out of range".to_string(),
        };
        let f = a.to_finding(4096);
        assert_eq!(f.offset, None);
        assert_eq!(
            f.coordinates,
            vec![(std::borrow::Cow::Borrowed("block"), u64::MAX)]
        );
    }

    /// A report of two anomalies at a 4 KiB block, for the golden document tests.
    fn golden_report() -> ScanReport {
        ScanReport::new(
            vec![
                Anomaly {
                    severity: Severity::Integrity,
                    category: Category::Inode,
                    location: Location {
                        block: Some(40),
                        group: Some(3),
                        inode: Some(12),
                    },
                    detail: "checksum \"bad\"".to_string(),
                },
                Anomaly {
                    severity: Severity::Cosmetic,
                    category: Category::Journal,
                    location: Location::default(),
                    detail: "note".to_string(),
                },
            ],
            false,
            crate::FindingReport::MAX_FINDINGS,
            4096,
        )
    }

    #[test]
    fn the_findings_document_is_a_versioned_golden_shape() {
        // The emitted JSON is a contract no Rust signature describes: a downstream parser
        // depends on it, and `cargo semver-checks` sees nothing when it changes. So the
        // whole document is pinned here, byte for byte, as an ext scan renders it — which
        // is the projection and the family's own words together, which is what a consumer
        // actually reads. A diff in this assertion is a change every consumer's parser
        // sees — which is exactly when `schema` must go up and the change must be
        // deliberate.
        assert_eq!(
            golden_report().to_report().to_json(),
            "{\"schema\":4,\"clean\":false,\"count\":2,\"truncated\":false,\"bad_ranges_unasked\":false,\"findings\":[\
             {\"severity\":\"integrity\",\"family\":\"ext\",\"category\":\"inode\",\
             \"offset\":163840,\"location\":{\"group\":3,\"inode\":12,\"block\":40},\
             \"detail\":\"checksum \\\"bad\\\"\"},\
             {\"severity\":\"cosmetic\",\"family\":\"ext\",\"category\":\"journal\",\
             \"location\":{},\"detail\":\"note\"}],\"source_failures\":[]}"
        );
        assert_eq!(
            golden_report().to_report().to_table(),
            "SEVERITY   CATEGORY  LOCATION                   DETAIL\n\
             integrity  inode     group 3 inode 12 block 40  checksum \"bad\"\n\
             cosmetic   journal   -                          note\n"
        );

        // A clean report is its own shape, and it carries the version too: a consumer that
        // only ever sees sound images must still be able to read the field.
        let clean = ScanReport::default().to_report();
        assert_eq!(
            clean.to_json(),
            "{\"schema\":4,\"clean\":true,\"count\":0,\"truncated\":false,\"bad_ranges_unasked\":false,\"findings\":[],\
             \"source_failures\":[]}"
        );
        assert_eq!(clean.to_table(), "no findings\n");
        assert_eq!(crate::finding::FINDINGS_SCHEMA_VERSION, 4);

        // A read the source failed is held apart from the findings, in a record of the same
        // shape, and counts towards no verdict while keeping the report from being clean.
        let failed = ScanReport::new(
            vec![
                ReadError::Io {
                    kind: std::io::ErrorKind::Other,
                    message: "the medium failed".to_string(),
                }
                .anomaly(),
                golden_report().anomalies()[1].clone(),
            ],
            false,
            crate::FindingReport::MAX_FINDINGS,
            4096,
        );
        assert_eq!(failed.anomalies().len(), 1);
        assert_eq!(failed.source_failures().len(), 1);
        assert_eq!(failed.worst_severity(), Some(Severity::Cosmetic));
        assert!(!failed.is_clean());
        let projected = failed.to_report();
        assert_eq!(
            projected.to_json(),
            "{\"schema\":4,\"clean\":false,\"count\":1,\"truncated\":false,\"bad_ranges_unasked\":false,\"findings\":[\
             {\"severity\":\"cosmetic\",\"family\":\"ext\",\"category\":\"journal\",\
             \"location\":{},\"detail\":\"note\"}],\"source_failures\":[\
             {\"severity\":\"structural\",\"family\":\"ext\",\"category\":\"source\",\
             \"location\":{},\"detail\":\"i/o error: the medium failed\"}]}"
        );
        assert_eq!(
            projected.to_table(),
            "SEVERITY  CATEGORY  LOCATION  DETAIL\n\
             cosmetic  journal   -         note\n\
             \n\
             source failure: i/o error: the medium failed\n"
        );
        assert!(projected.to_sarif(None).contains(
            "{\"executionSuccessful\":false,\"toolExecutionNotifications\":[\
             {\"level\":\"error\",\"message\":{\"text\":\"source failure: i/o error: the \
             medium failed\"}}]}"
        ));
        // A short read is the image's, and stays a finding.
        let short = ReadError::Io {
            kind: std::io::ErrorKind::UnexpectedEof,
            message: "failed to fill whole buffer".to_string(),
        }
        .anomaly();
        assert_eq!(
            (short.severity, short.category),
            (Severity::Structural, Category::Superblock)
        );
    }

    #[test]
    fn the_findings_document_projects_to_sarif() {
        // A clean report is a well-formed, empty SARIF log: no rules, no results.
        assert_eq!(
            ScanReport::default().to_report().to_sarif(None),
            "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\
             \"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"ferrosys\",\
             \"rules\":[]}},\"results\":[]}]}"
        );

        // Two anomalies, two categories: one rule apiece, named for the family as well as
        // the subsystem; severity maps to the SARIF level, the coordinates become a logical
        // location, the byte offset an address, the image URI a physical location, and the
        // typed value rides in `properties`. The detail escapes like any JSON string.
        let expected = String::from(
            "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\
             \"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"ferrosys\",\"rules\":[",
        ) + "{\"id\":\"ext/inode\",\"name\":\"ext/inode\",\"shortDescription\":{\"text\":\"ext inode finding\"}},"
            + "{\"id\":\"ext/journal\",\"name\":\"ext/journal\",\"shortDescription\":{\"text\":\"ext journal finding\"}}"
            + "]}},\"results\":["
            + "{\"ruleId\":\"ext/inode\",\"level\":\"error\",\"message\":{\"text\":\"checksum \\\"bad\\\"\"},"
            + "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"disk.img\"},"
            + "\"address\":{\"absoluteAddress\":163840}},"
            + "\"logicalLocations\":[{\"fullyQualifiedName\":\"group 3 inode 12 block 40\"}]}],"
            + "\"properties\":{\"severity\":\"integrity\",\"family\":\"ext\",\"category\":\"inode\","
            + "\"offset\":163840,\"group\":3,\"inode\":12,\"block\":40}},"
            + "{\"ruleId\":\"ext/journal\",\"level\":\"note\",\"message\":{\"text\":\"note\"},"
            + "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"disk.img\"}}}],"
            + "\"properties\":{\"severity\":\"cosmetic\",\"family\":\"ext\",\"category\":\"journal\"}}"
            + "]}]}";
        assert_eq!(
            golden_report().to_report().to_sarif(Some("disk.img")),
            expected
        );

        // Without an artifact URI and with no coordinates, a result carries no `locations`.
        let bare = ScanReport::new(
            vec![Anomaly {
                severity: Severity::Conformance,
                category: Category::Superblock,
                location: Location::default(),
                detail: "x".to_string(),
            }],
            false,
            crate::FindingReport::MAX_FINDINGS,
            4096,
        );
        assert!(bare.to_report().to_sarif(None).contains(
            "\"ruleId\":\"ext/superblock\",\"level\":\"warning\",\"message\":{\"text\":\"x\"},\
             \"properties\":{\"severity\":\"conformance\",\"family\":\"ext\",\"category\":\"superblock\"}"
        ));
    }

    /// A filesystem this crate wrote, left needing recovery: its journal holds two committed
    /// transactions — blocks 3000 and 3001 in the first, a revoke of 3000 and block 3002 in
    /// the second — and its superblock carries `needs_recovery`. Answers the image and the
    /// block the journal superblock sits at.
    fn needing_recovery() -> (Vec<u8>, usize) {
        use crate::bytes::put_u32_be;
        let image = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(image.as_slice())).unwrap();
        let jsb = usize::try_from(r.journal_superblock_block().unwrap().unwrap()).unwrap();
        let bs = r.block_size;
        drop(r);
        let mut bytes = image;
        let at = |n: usize| (jsb + n) * bs;
        // The journal this crate writes is one contiguous run with no journal features, so
        // log block n is the block n past its superblock, and a tag is eight bytes.
        put_u32_be(&mut bytes, at(0) + crate::journal::offset::START, 1);
        let header = |b: &mut Vec<u8>, at: usize, kind: u32, seq: u32| {
            put_u32_be(b, at, crate::journal::JBD2_MAGIC);
            put_u32_be(b, at + 4, kind);
            put_u32_be(b, at + 8, seq);
        };
        header(&mut bytes, at(1), crate::journal::BLOCKTYPE_DESCRIPTOR, 1);
        put_u32_be(&mut bytes, at(1) + 12, 3000);
        put_u32_be(&mut bytes, at(1) + 16, 0);
        put_u32_be(&mut bytes, at(1) + 36, 3001);
        put_u32_be(
            &mut bytes,
            at(1) + 40,
            crate::journal::TAG_SAME_UUID | crate::journal::TAG_LAST,
        );
        bytes[at(2)..at(3)].fill(0xa1);
        bytes[at(3)..at(4)].fill(0xa2);
        header(&mut bytes, at(4), crate::journal::BLOCKTYPE_COMMIT, 1);
        header(&mut bytes, at(5), crate::journal::BLOCKTYPE_REVOKE, 2);
        put_u32_be(&mut bytes, at(5) + 12, 20);
        put_u32_be(&mut bytes, at(5) + 16, 3000);
        header(&mut bytes, at(6), crate::journal::BLOCKTYPE_DESCRIPTOR, 2);
        put_u32_be(&mut bytes, at(6) + 12, 3002);
        put_u32_be(&mut bytes, at(6) + 16, crate::journal::TAG_LAST);
        bytes[at(7)..at(8)].fill(0xa3);
        header(&mut bytes, at(8), crate::journal::BLOCKTYPE_COMMIT, 2);
        // And the superblock says so, under a checksum that covers the word.
        let incompat = crate::bytes::get_u32(&bytes, 1024 + SuperBlock::FEATURE_INCOMPAT_OFFSET);
        crate::bytes::put_u32(
            &mut bytes,
            1024 + SuperBlock::FEATURE_INCOMPAT_OFFSET,
            incompat | INCOMPAT_RECOVER,
        );
        let sum = superblock_checksum(&bytes[1024..2048]);
        crate::bytes::put_u32(&mut bytes, 1024 + SuperBlock::CHECKSUM_OFFSET, sum);
        (bytes, jsb)
    }

    /// A sound image of 16 MiB left needing recovery, its journal holding one committed copy of
    /// each block `logged` as the image has it. What a caller then does to the home blocks is
    /// what the crash left there.
    fn crashed_with_copies_of(logged: &[usize]) -> Vec<u8> {
        use crate::bytes::put_u32_be;
        let mut bytes = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let jsb = usize::try_from(r.journal_superblock_block().unwrap().unwrap()).unwrap();
        let bs = r.block_size;
        drop(r);
        let incompat = 1024 + SuperBlock::FEATURE_INCOMPAT_OFFSET;
        let word = crate::bytes::get_u32(&bytes, incompat);
        crate::bytes::put_u32(&mut bytes, incompat, word | INCOMPAT_RECOVER);
        reseal_superblock(&mut bytes);

        let at = |n: usize| (jsb + n) * bs;
        put_u32_be(&mut bytes, at(0) + crate::journal::offset::START, 1);
        let commit = logged.len() + 2;
        for (n, kind) in [
            (1, crate::journal::BLOCKTYPE_DESCRIPTOR),
            (commit, crate::journal::BLOCKTYPE_COMMIT),
        ] {
            put_u32_be(&mut bytes, at(n), crate::journal::JBD2_MAGIC);
            put_u32_be(&mut bytes, at(n) + 4, kind);
            put_u32_be(&mut bytes, at(n) + 8, 1);
        }
        let mut tag = at(1) + 12;
        for (i, &home) in logged.iter().enumerate() {
            let mut flags = 0;
            if i > 0 {
                flags |= crate::journal::TAG_SAME_UUID;
            }
            if i + 1 == logged.len() {
                flags |= crate::journal::TAG_LAST;
            }
            put_u32_be(&mut bytes, tag, u32::try_from(home).unwrap());
            put_u32_be(&mut bytes, tag + 4, flags);
            tag += if i == 0 { 24 } else { 8 };
            bytes.copy_within(home * bs..(home + 1) * bs, at(2 + i));
        }
        bytes
    }

    /// Where the journal's superblock is in `bytes`, an image of 4 KiB blocks.
    fn journal_record(bytes: &[u8]) -> usize {
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut r = Reader::open_with(std::io::Cursor::new(bytes), &lenient).unwrap();
        let block = r.journal_superblock_block().unwrap().unwrap();
        usize::try_from(block).unwrap() * r.block_size
    }

    #[test]
    fn an_error_the_journal_records_is_a_note_at_rest_and_with_a_log() {
        // A driver leaves the word as it stops. Nothing a read answers rests on it, so a strict
        // open stands and the scan says what the driver recorded.
        let at_rest = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        for (what, sound) in [
            ("at rest", at_rest),
            ("with a log", crashed_with_copies_of(&[3000])),
        ] {
            let errors = |bytes: &[u8]| -> Vec<(Severity, Category, String)> {
                Reader::open(std::io::Cursor::new(bytes))
                    .expect("a strict open")
                    .scan()
                    .anomalies()
                    .iter()
                    .filter(|a| a.detail.contains("records error"))
                    .map(|a| (a.severity, a.category, a.detail.clone()))
                    .collect()
            };
            assert_eq!(errors(&sound), [], "{what}");
            let at = journal_record(&sound) + crate::journal::offset::ERRNO;
            for code in [-5i32, 5] {
                let mut bytes = sound.clone();
                bytes[at..at + 4].copy_from_slice(&code.to_be_bytes());
                assert_eq!(
                    errors(&bytes),
                    [(
                        Severity::Cosmetic,
                        Category::Journal,
                        ReadError::JournalError { code }.to_string()
                    )],
                    "{what}"
                );
            }
        }
    }

    #[test]
    fn an_inodes_count_is_held_to_what_it_holds() {
        let meta = Metadata::new(0o644, Timestamp::from_secs(0));
        let tree = TreeBuilder::new()
            .file(b"/one".to_vec(), vec![7u8; 4096], meta)
            .file(b"/none".to_vec(), Vec::new(), meta);
        let sound = format(tree, 16 * MIB, opts()).unwrap().into_bytes();
        let counts = |bytes: &[u8]| -> Vec<Anomaly> {
            let mut r = Reader::open(std::io::Cursor::new(bytes)).unwrap();
            r.scan().anomalies().to_vec()
        };
        assert_eq!(counts(&sound), []);
        let mut r = Reader::open(std::io::Cursor::new(sound.as_slice())).unwrap();
        let one = r.lookup(b"/one").unwrap().0;
        let none = r.lookup(b"/none").unwrap().0;
        let journal = r.inode(8).unwrap().blocks;
        drop(r);
        for (inode, found) in [(one, 8), (none, 0), (8, journal)] {
            for recorded in [found + 8, found + 1] {
                let mut bytes = sound.clone();
                let at = inode_offset(&bytes, inode);
                crate::bytes::put_u32(&mut bytes[at..], 0x1c, u32::try_from(recorded).unwrap());
                reseal_inode(&mut bytes, inode);
                let expected = ReadError::BlockCount {
                    inode,
                    recorded,
                    found,
                };
                assert_eq!(counts(&bytes), [expected.anomaly()]);
            }
        }
    }

    #[test]
    fn a_journal_file_with_no_links_holds_no_log_to_apply() {
        // At rest it is the scan's to report, and nothing else reads the journal. With a log to
        // apply, a strict open refuses it, and a lenient one applies the log and reports it once.
        let detail = "a journal file with no links";
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let unlinked = |mut bytes: Vec<u8>| {
            let at = inode_offset(&bytes, 8);
            bytes[at + 0x1a..at + 0x1c].fill(0);
            reseal_inode(&mut bytes, 8);
            bytes
        };
        let named = |bytes: &[u8]| {
            let mut r = Reader::open_with(std::io::Cursor::new(bytes), &lenient).unwrap();
            r.scan()
                .anomalies()
                .iter()
                .filter(|a| a.detail.contains(detail) && a.severity == Severity::Structural)
                .count()
        };
        let at_rest = unlinked(
            format(TreeBuilder::new(), 16 * MIB, opts())
                .unwrap()
                .into_bytes(),
        );
        assert!(Reader::open(std::io::Cursor::new(at_rest.as_slice())).is_ok());
        assert_eq!(named(&at_rest), 1);

        let dirty = unlinked(crashed_with_copies_of(&[3000]));
        let refused = Reader::open(std::io::Cursor::new(dirty.as_slice())).err();
        assert!(
            matches!(
                refused,
                Some(ReadError::JournalMalformed { detail: d, .. }) if d == detail
            ),
            "{refused:?}"
        );
        assert_eq!(named(&dirty), 1);
    }

    #[test]
    fn a_log_too_short_to_be_one_is_refused_and_a_lenient_open_reads_the_homes() {
        // The log holds one block of the letter a, whose home holds zeros.
        let detail = "a journal of fewer than 1024 blocks";
        let mut bytes = crashed_with_copies_of(&[3000]);
        let at = journal_record(&bytes);
        bytes[at + 2 * 4096..at + 3 * 4096].fill(b'a');
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let home = |bytes: &[u8]| {
            let mut r = Reader::open_with(std::io::Cursor::new(bytes), &lenient).unwrap();
            r.block(3000).unwrap()[0]
        };
        assert_eq!(home(&bytes), b'a');
        crate::bytes::put_u32_be(&mut bytes, at + crate::journal::offset::MAX_LEN, 1023);
        let refused = Reader::open(std::io::Cursor::new(bytes.as_slice())).err();
        assert!(
            matches!(
                refused,
                Some(ReadError::JournalMalformed { detail: d, .. }) if d == detail
            ),
            "{refused:?}"
        );
        assert_eq!(home(&bytes), 0);
    }

    #[test]
    fn a_fault_the_journal_was_read_past_is_a_scans_to_report() {
        // The journal's own inode does not hold to its checksum on disk, and the journal carries
        // a sound copy of the block it is in. A scan reads the sound one.
        let sound = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let inode = inode_offset(&sound, 8);
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let faults = |bytes: &[u8]| -> Vec<String> {
            Reader::open_with(std::io::Cursor::new(bytes), &lenient)
                .expect("a lenient open")
                .scan()
                .anomalies()
                .iter()
                .filter(|a| a.severity > Severity::Cosmetic)
                .map(|a| a.detail.clone())
                .collect()
        };
        for carried in [true, false] {
            let logged = if carried { inode / 4096 } else { 3000 };
            let mut bytes = crashed_with_copies_of(&[logged]);
            assert_eq!(faults(&bytes), [""; 0], "{carried}");
            bytes[inode + Inode::CHECKSUM_LO_OFFSET] ^= 0xff;
            let opened = Reader::open(std::io::Cursor::new(bytes.as_slice()));
            assert!(
                matches!(
                    opened.as_ref().err(),
                    Some(ReadError::ChecksumMismatch {
                        object: "inode",
                        index: 8,
                        ..
                    })
                ),
                "{carried}: {:?}",
                opened.err()
            );
            // Reported once, and as the home's where the scan reads another copy.
            let found = faults(&bytes);
            assert_eq!(found.len(), 1, "{carried}: {found:?}");
            assert_eq!(found[0].contains("home blocks"), carried, "{found:?}");
        }
    }

    #[test]
    fn a_filesystem_that_grew_before_it_crashed_is_recovered() {
        // The superblock on disk has the length from before, and the log holds the new one and a
        // block past the old end.
        let grown = crashed_with_copies_of(&[0, 3600]);
        let mut bytes = grown.clone();
        crate::bytes::put_u32(&mut bytes, 1024 + 4, 3500);
        reseal_superblock(&mut bytes);
        let r = Reader::open(std::io::Cursor::new(bytes.as_slice())).expect("a strict open");
        assert_eq!(r.superblock().blocks_count, 4096);
        assert_eq!(r.journal_replay().map(|j| j.blocks), Some(2));

        // Without the new length in the log, the copy is of a block no filesystem here has.
        let mut alone = crashed_with_copies_of(&[3600]);
        crate::bytes::put_u32(&mut alone, 1024 + 4, 3500);
        reseal_superblock(&mut alone);
        assert!(matches!(
            Reader::open(std::io::Cursor::new(alone.as_slice())),
            Err(ReadError::JournalMalformed {
                detail: "a copy of a block past the filesystem",
                ..
            })
        ));
    }

    #[test]
    fn a_recovery_that_fails_over_a_short_source_says_what_it_met() {
        // The home superblock records more blocks than the source holds, which is why no
        // recovery reads a log past the end. A copy whose checksum does not hold is another
        // fault, and named as itself.
        let mut bytes = crashed_with_copies_of(&[3000]);
        crate::bytes::put_u32(&mut bytes, 1024 + 4, 5000);
        reseal_superblock(&mut bytes);
        let open = |bytes: &[u8]| Reader::open(std::io::Cursor::new(bytes)).err();
        assert!(matches!(
            open(&bytes),
            Some(ReadError::SourceTooShort { .. })
        ));
        let at = inode_offset(&bytes, 8);
        bytes[at + Inode::CHECKSUM_LO_OFFSET] ^= 0xff;
        assert!(matches!(
            open(&bytes),
            Some(ReadError::ChecksumMismatch {
                object: "inode",
                ..
            })
        ));
    }

    #[test]
    fn a_checksum_algorithm_the_format_does_not_define_is_found() {
        let mut bytes = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        bytes[1024 + 0x175] = 9;
        reseal_superblock(&mut bytes);
        let report = Reader::open(std::io::Cursor::new(bytes.as_slice()))
            .expect("open")
            .scan();
        assert_eq!(report.anomalies().len(), 1, "{report:?}");
        assert!(report.anomalies()[0].detail.contains("s_checksum_type"));
    }

    #[test]
    fn an_inode_in_a_bitmap_that_does_not_hold_is_in_use_by_no_ones_word() {
        let sound = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let bitmap = 4096 * crate::bytes::get_u32(&sound, 4096 + 4) as usize;
        // The bitmap itself, and the flags of the descriptor that says where it is.
        for at in [bitmap, 4096 + 0x12] {
            let mut bytes = sound.clone();
            bytes[at] ^= 0x01;
            let mut strict = Reader::open(std::io::Cursor::new(bytes.as_slice())).expect("open");
            for _ in 0..2 {
                assert!(
                    matches!(
                        strict.inode_allocation(ROOT_INO),
                        Err(ReadError::ChecksumMismatch { .. })
                    ),
                    "{at:#x}"
                );
            }
            let options = OpenOptions::new().policy(ReadPolicy::Lenient);
            let mut lenient =
                Reader::open_with(std::io::Cursor::new(bytes.as_slice()), &options).expect("open");
            assert_eq!(
                lenient.inode_allocation(ROOT_INO),
                Ok(InodeAllocation::Unknown)
            );
            assert_eq!(lenient.passed_deviations().findings().len(), 1);
        }
    }

    #[test]
    fn a_journal_longer_than_the_image_holds_is_refused_before_its_log_is_walked() {
        // The journal inode and its superblock both claim a million blocks, which the inode's
        // size allows, and the image holds 4096. A walk of a log that long could visit a
        // million block reads on every open; it is refused on the journal superblock instead.
        use crate::bytes::put_u32_be;
        let (mut bytes, jsb) = needing_recovery();
        let bs = 4096;
        let at = inode_offset(&bytes, 8);
        put_u32_be(
            &mut bytes,
            jsb * bs + crate::journal::offset::MAX_LEN,
            1_000_000,
        );
        let size: u64 = 1_000_000 * bs as u64;
        crate::bytes::put_u32(&mut bytes, at + 0x04, size as u32);
        crate::bytes::put_u32(&mut bytes, at + 0x6C, (size >> 32) as u32);
        reseal_inode(&mut bytes, 8);
        let opened = Reader::open(std::io::Cursor::new(bytes.as_slice()));
        assert!(
            matches!(
                opened,
                Err(ReadError::JournalMalformed {
                    detail: "a journal longer than the file holding it",
                    ..
                })
            ),
            "{:?}",
            opened.err()
        );
    }

    #[test]
    fn needing_recovery_without_a_journal_is_malformed() {
        // `needs_recovery` names a journal's content, so a filesystem without one that sets it
        // does not hold together. That is a fault in the image, not a journal kept elsewhere.
        let (mut bytes, _) = needing_recovery();
        // `s_feature_compat` is the word at 0x5C, and `has_journal` its 0x4 bit.
        let at = 1024 + 0x5C;
        let compat = crate::bytes::get_u32(&bytes, at);
        crate::bytes::put_u32(&mut bytes, at, compat & !0x4);
        let sum = superblock_checksum(&bytes[1024..2048]);
        crate::bytes::put_u32(&mut bytes, 1024 + SuperBlock::CHECKSUM_OFFSET, sum);
        let opened = Reader::open(std::io::Cursor::new(bytes.as_slice()));
        assert!(
            matches!(opened, Err(ReadError::JournalMalformed { .. })),
            "{:?}",
            opened.err()
        );
    }

    #[test]
    fn a_forged_log_is_replayed_over_the_homes() {
        let (bytes, _) = needing_recovery();
        let mut r = Reader::open(std::io::Cursor::new(bytes.as_slice())).expect("open");
        assert!(r.needs_recovery());
        let replay = *r.journal_replay().expect("replayed");
        assert_eq!(
            (replay.transactions, replay.blocks, replay.skipped),
            (2, 2, 0)
        );
        // 3000 was revoked by the second transaction; 3001 and 3002 read from the log.
        assert_eq!(r.read_block(3000).unwrap(), bytes[3000 * 4096..3001 * 4096]);
        assert!(r.read_block(3001).unwrap().iter().all(|&b| b == 0xa2));
        assert!(r.read_block(3002).unwrap().iter().all(|&b| b == 0xa3));
        // A read spanning a replayed block and its neighbours takes each from its own place.
        let mut span = vec![0u8; 3 * 4096];
        let got = r.read_at(3000 * 4096 + 100, span.len()).unwrap();
        span.copy_from_slice(&got);
        assert_eq!(span[..4096 - 100], bytes[3000 * 4096 + 100..3001 * 4096]);
        assert!(span[4096 - 100..2 * 4096 - 100].iter().all(|&b| b == 0xa2));
        assert!(span[2 * 4096 - 100..].iter().take(100).all(|&b| b == 0xa3));
        // What a scan says of it is the one thing the log records about the filesystem:
        // that it was not cleanly unmounted.
        assert_eq!(
            r.scan().anomalies(),
            [ReadError::NotCleanlyUnmounted.anomaly()],
        );
    }

    #[test]
    fn a_journal_left_as_it_is_reads_the_homes_and_a_strict_open_refuses_it() {
        let (bytes, _) = needing_recovery();
        let as_on_disk = OpenOptions::new().recovery(JournalRecovery::AsOnDisk);
        // A strict read answers only for a filesystem it reads whole, and this one is short of
        // the writes its journal holds.
        let refused = Reader::open_with(std::io::Cursor::new(bytes.as_slice()), &as_on_disk);
        assert!(
            matches!(refused, Err(ReadError::NeedsRecovery)),
            "{:?}",
            refused.err()
        );

        let mut r = Reader::open_with(
            std::io::Cursor::new(bytes.as_slice()),
            &as_on_disk.policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        assert!(r.needs_recovery());
        assert!(r.journal_replay().is_none());
        // Every block the log rewrites reads as its home holds it, and so does a read spanning
        // them.
        for block in 3000..3003_usize {
            assert_eq!(
                r.read_block(block as u64).unwrap(),
                bytes[block * 4096..(block + 1) * 4096]
            );
        }
        assert_eq!(
            r.read_at(3000 * 4096 + 100, 2 * 4096).unwrap(),
            bytes[3000 * 4096 + 100..3002 * 4096 + 100]
        );
        // The unclean shutdown is reported once, at the conformance line, in the words every
        // family uses for one.
        let found = r.scan().anomalies().to_vec();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].severity, found[0].category),
            (Severity::Conformance, Category::Superblock)
        );
        assert!(
            found[0]
                .detail
                .starts_with(crate::finding::NOT_CLEANLY_UNMOUNTED),
            "{}",
            found[0].detail
        );
        // And the open kept what it went past.
        assert_eq!(r.passed.findings().len(), 1);
    }

    #[test]
    fn a_journal_left_as_it_is_is_held_together_by_a_scan() {
        // What a recovery would refuse, a scan reports under either choice of what a read does
        // with the journal: no journal at all, a log that names a block past the filesystem,
        // and a copy whose tag is torn.
        let (sound, jsb) = needing_recovery();
        let journalless = {
            let mut bytes = sound.clone();
            let compat = crate::bytes::get_u32(&bytes, 1024 + 0x5C);
            crate::bytes::put_u32(&mut bytes, 1024 + 0x5C, compat & !0x4);
            crate::bytes::put_u32(&mut bytes, 1024 + 0xE0, 0);
            let sum = superblock_checksum(&bytes[1024..2048]);
            crate::bytes::put_u32(&mut bytes, 1024 + SuperBlock::CHECKSUM_OFFSET, sum);
            bytes
        };
        let with = |at: usize, value: u32| {
            let mut bytes = sound.clone();
            crate::bytes::put_u32_be(&mut bytes, jsb * 4096 + at, value);
            bytes
        };
        for (what, bytes) in [
            ("no journal", journalless),
            ("a journal of another block size", with(0x0c, 1024)),
            ("a home past the filesystem", with(4096 + 12, 1 << 30)),
        ] {
            for recovery in [JournalRecovery::Replay, JournalRecovery::AsOnDisk] {
                let options = OpenOptions::new()
                    .recovery(recovery)
                    .policy(ReadPolicy::Lenient);
                let mut r = Reader::open_with(std::io::Cursor::new(bytes.as_slice()), &options)
                    .expect(what);
                let report = r.scan();
                assert!(
                    report
                        .anomalies()
                        .iter()
                        .any(|a| a.category == Category::Journal
                            && a.severity == Severity::Structural),
                    "{what}, {recovery:?}: {report:?}"
                );
            }
        }
    }

    #[test]
    fn a_damaged_journal_inode_at_rest_is_a_scans_to_report_and_no_reads() {
        // The journal of a filesystem that asks for no recovery holds nothing a read rests on,
        // so opening one says nothing of a fault in it, under either policy.
        let mut bytes = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let at = inode_offset(&bytes, 8);
        bytes[at + Inode::CHECKSUM_LO_OFFSET] ^= 0xff;
        Reader::open(std::io::Cursor::new(bytes.as_slice())).expect("a strict open");
        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut r = Reader::open_with(std::io::Cursor::new(bytes.as_slice()), &lenient).unwrap();
        assert!(r.passed.is_empty(), "{:?}", r.passed);
        let report = r.scan();
        assert!(
            report
                .anomalies()
                .iter()
                .any(|a| a.location.inode == Some(8) || a.category == Category::Journal),
            "{report:?}"
        );
    }

    /// Seal group 0's descriptor over what it holds.
    fn reseal_first_descriptor(bytes: &mut [u8]) {
        let mut r = Reader::open(std::io::Cursor::new(&*bytes)).expect("open");
        let raw = r.group_descriptor_raw(0).expect("a descriptor");
        let sum = r.descriptor_checksum(0, &raw, &r.checksummer());
        put_u16(bytes, 4096 + GroupDescriptor::CHECKSUM_OFFSET, sum);
    }

    #[test]
    fn an_inode_is_in_use_free_or_never_written() {
        let bytes = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let asked = |bytes: &[u8], number| {
            Reader::open(std::io::Cursor::new(bytes))
                .expect("open")
                .inode_allocation(number)
        };
        assert_eq!(asked(&bytes, ROOT_INO), Ok(InodeAllocation::InUse));
        // The table this crate writes is zeros past the last inode, and its descriptor says so.
        assert_eq!(asked(&bytes, 500), Ok(InodeAllocation::Free));
        for number in [0, u32::MAX] {
            assert_eq!(
                asked(&bytes, number),
                Err(ReadError::NoSuchInode { inode: number })
            );
        }
        // Without the flag, the slots the descriptor counts as never given out hold whatever
        // the device did.
        let mut unzeroed = bytes;
        let flags = 4096 + 0x12;
        unzeroed[flags] &= !(BG_INODE_ZEROED as u8);
        reseal_first_descriptor(&mut unzeroed);
        assert_eq!(asked(&unzeroed, 500), Ok(InodeAllocation::Uninitialized));
        assert_eq!(asked(&unzeroed, ROOT_INO), Ok(InodeAllocation::InUse));
    }

    #[test]
    fn a_filesystem_asking_for_no_recovery_reads_the_same_either_way() {
        let image = format(TreeBuilder::new(), 16 * MIB, opts())
            .unwrap()
            .into_bytes();
        let mut replayed = Reader::open(std::io::Cursor::new(image.as_slice())).expect("open");
        let mut as_on_disk = Reader::open_with(
            std::io::Cursor::new(image.as_slice()),
            &OpenOptions::new().recovery(JournalRecovery::AsOnDisk),
        )
        .expect("a strict open of a clean filesystem");
        assert!(!as_on_disk.needs_recovery());
        assert_eq!(replayed.scan().anomalies(), as_on_disk.scan().anomalies());
        assert!(replayed.scan().anomalies().is_empty());
    }

    #[test]
    fn reader_never_panics_on_a_mangled_log() {
        // The log is read from bytes the image supplies, at open, before anything else a
        // caller asks for. Every byte of the journal superblock and the log is flipped in
        // turn, and the log is cut short at assorted points; opening and reading must answer
        // with an error or a view, never a panic.
        let (bytes, jsb) = needing_recovery();
        let bs = 4096;
        fn drive(bytes: &[u8]) {
            for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
                if let Ok(mut r) = Reader::open_with(
                    std::io::Cursor::new(bytes),
                    &OpenOptions::new().policy(policy),
                ) {
                    let _ = r.walk();
                    let _ = r.scan();
                    for block in [0, 1, 3000, 3001, 3002] {
                        let _ = r.read_block(block);
                    }
                }
            }
        }
        drive(&bytes);
        let mut flip = bytes.clone();
        let mut i = jsb * bs;
        while i < (jsb + 9) * bs {
            let orig = flip[i];
            // Every byte of the headers and tags three ways — the high bit, the low bit, all
            // of them — and a stride through the rest of each block one way.
            let header = i % bs < 64;
            let ways: &[u8] = if header { &[0xff, 0x01, 0x80] } else { &[0xff] };
            for &x in ways {
                flip[i] = orig ^ x;
                drive(&flip);
            }
            flip[i] = orig;
            i += if header { 1 } else { 251 };
        }
        for n in 0..9 {
            drive(&bytes[..(jsb + n) * bs + 7]);
        }
    }

    /// Read everything a strict extraction reads of `bytes`: every name, every node's
    /// attributes, every file's bytes and every link's target, each name looked up again by
    /// its path. Answers the first refusal that is a verdict on the image; a cap the test
    /// set and a feature the reader does not follow are neither.
    fn strict_refusal(bytes: &[u8]) -> Option<ReadError> {
        let limits = Limits::new().max_file_bytes(1 << 20);
        let options = OpenOptions::new().limits(limits);
        let verdict = |e: ReadError| {
            (!matches!(
                TreeError::from(e.clone()),
                TreeError::LimitExceeded { .. }
                    | TreeError::Unsupported { .. }
                    | TreeError::Io { .. }
            ))
            .then_some(e)
        };
        let mut r = match Reader::open_with(std::io::Cursor::new(bytes), &options) {
            Ok(r) => r,
            Err(e) => return verdict(e),
        };
        let entries = match r.walk() {
            Ok(entries) => entries,
            Err(e) => return verdict(e),
        };
        for entry in entries {
            let mut read = || -> Result<(), ReadError> {
                r.lookup_no_follow(&entry.path)?;
                r.xattrs(&entry.inode)?;
                if is_regular(&entry.inode) {
                    r.read_data(&entry.inode)?;
                } else if is_symlink(&entry.inode) {
                    r.read_symlink(&entry.inode)?;
                }
                Ok(())
            };
            if let Err(e) = read()
                && let Some(e) = verdict(e)
            {
                return Some(e);
            }
        }
        None
    }

    #[test]
    fn a_scan_names_what_a_strict_read_refuses() {
        // The rule a scan exists for: where reading a filesystem strictly refuses it, a
        // scan of the same bytes has something to say. Held here over one-byte damage to
        // every structure a small tree is made of — the superblock, the descriptors, the
        // bitmaps, each inode in use, each directory block, an attribute block — on an image
        // with metadata checksums and on one without, where nothing but the scan's own walk
        // of each structure can name the damage.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let tree = || {
            TreeBuilder::new()
                .directory(b"/etc".to_vec(), m(0o755))
                .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
                .xattr(b"user.note".to_vec(), vec![b'n'; 300])
                .symlink(b"/etc/link".to_vec(), vec![b't'; 100], m(0o777))
                .file(b"/big".to_vec(), vec![0x42; 40_000], m(0o600))
                .hardlink(b"/big2".to_vec(), b"/big".to_vec(), m(0o600))
        };
        for (what, options) in [("checksummed", opts()), ("plain", opts_no_csum())] {
            let image = format(tree(), 16 * MIB, options).unwrap().into_bytes();
            assert!(
                strict_refusal(&image).is_none(),
                "{what}: the fixture reads"
            );
            // The blocks to damage: the first of the image, which holds the superblock and
            // the descriptors; each group-0 bitmap; the inode table blocks holding the
            // inodes in use; and every block a directory or an attribute set occupies.
            let mut blocks: Vec<u64> = vec![0, 1];
            {
                let mut r = Reader::open(std::io::Cursor::new(&image)).unwrap();
                assert!(r.scan().is_clean(), "{what}: {:?}", r.scan().anomalies());
                let desc = r.group_descriptor(0).unwrap();
                blocks.extend([desc.block_bitmap, desc.inode_bitmap, desc.inode_table]);
                let root = r.inode(ROOT_INO).unwrap();
                blocks.extend(r.data_blocks(&root).unwrap());
                for entry in r.walk().unwrap() {
                    if is_dir(&entry.inode) {
                        blocks.extend(r.data_blocks(&entry.inode).unwrap());
                    }
                    if entry.inode.file_acl != 0 {
                        blocks.push(entry.inode.file_acl);
                    }
                }
            }
            blocks.sort_unstable();
            blocks.dedup();
            let mut damaged = image.clone();
            let mut refused = 0;
            let mut unnamed = Vec::new();
            for &block in &blocks {
                let base = usize::try_from(block).unwrap() * 4096;
                // Every byte of the block that holds anything, and the byte after each, so
                // a field of zeros beside a set one is damaged too.
                for at in base..base + 4096 {
                    if image[at] == 0 && (at == base || image[at - 1] == 0) {
                        continue;
                    }
                    damaged[at] ^= 0xff;
                    if let Some(refusal) = strict_refusal(&damaged) {
                        refused += 1;
                        let named = Reader::open_with(
                            std::io::Cursor::new(&damaged),
                            &OpenOptions::new().policy(ReadPolicy::Lenient),
                        )
                        .map_or(true, |mut r| !r.scan().is_clean());
                        if !named {
                            unnamed.push((block, at - base, refusal.to_string()));
                        }
                    }
                    damaged[at] = image[at];
                }
            }
            assert!(
                refused > 50,
                "{what}: only {refused} mutations were refused"
            );
            assert!(
                unnamed.is_empty(),
                "{what}: {} of {refused} strict refusals scan clean, the first: {:?}",
                unnamed.len(),
                &unnamed[..unnamed.len().min(40)]
            );
        }
    }

    #[test]
    fn reader_never_panics_on_mangled_images() {
        // The never-panic contract: opening and every read path return errors on
        // malformed bytes, never crash. A deterministic smoke test over degenerate
        // geometry, truncations, and bit-flips of a valid image; the cargo-fuzz
        // target in fuzz/ is the exhaustive version.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/etc".to_vec(), m(0o755))
            .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), m(0o644))
            .file(b"/big".to_vec(), vec![0x42; 40_000], m(0o600));
        let image = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        fn drive(bytes: &[u8]) {
            if let Ok(mut r) = Reader::open(std::io::Cursor::new(bytes)) {
                let _ = r.walk();
                let _ = r.verify_checksums();
                let _ = r.scan();
            }
            if let Ok(mut r) = Reader::open_with(
                std::io::Cursor::new(bytes),
                &OpenOptions::new().base(512).policy(ReadPolicy::Lenient),
            ) {
                let _ = r.scan();
            }
        }

        // The pristine image drives clean.
        drive(&image);

        // Degenerate geometry that would divide by zero or underflow if unguarded:
        // an enormous inode count, a first data block past the end, and zeroed
        // blocks-per-group and inodes-per-group. Offsets are into the primary
        // superblock at byte 1024.
        for (off, fill) in [
            (0x00usize, 0xffu8), // s_inodes_count enormous
            (0x14, 0xff),        // s_first_data_block past the end
            (0x20, 0x00),        // s_blocks_per_group = 0
            (0x28, 0x00),        // s_inodes_per_group = 0
        ] {
            let mut mangled = image.clone();
            mangled[1024 + off..1024 + off + 4].fill(fill);
            drive(&mangled);
        }

        // Truncations at assorted lengths.
        for len in [0usize, 1, 512, 1023, 1024, 1025, 2048, 4096, 8192, 65_536] {
            drive(&image[..len.min(image.len())]);
        }

        // Deterministic single-byte flips across the metadata region, one image
        // reused (flip, drive, restore) so the sweep stays cheap.
        let mut flip = image.clone();
        let span = flip.len().min(64 * 1024);
        let mut i = 0usize;
        while i < span {
            let orig = flip[i];
            flip[i] ^= 0xff;
            drive(&flip);
            flip[i] = orig;
            i += 251; // a prime stride so flips land on varied field offsets
        }

        // A few fixed non-image patterns.
        drive(&vec![0x00u8; 4096 * 8]);
        drive(&vec![0xffu8; 4096 * 8]);
        let ramp: Vec<u8> = (0..8192u32).map(|k| (k % 256) as u8).collect();
        drive(&ramp);
    }

    #[test]
    fn walk_bounds_a_directory_cycle() {
        // Patch the "b" entry in /a's directory block to point back at the root inode,
        // making the tree cyclic. The image carries no checksums, so the walk follows the
        // patched entry; the visited-inode bound descends each directory once and returns,
        // where an unbounded walk would recurse to the depth cap and error.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, time);
        let src = TreeBuilder::new()
            .directory(b"/a".to_vec(), m(0o755))
            .directory(b"/a/b".to_vec(), m(0o755));
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();

        // The physical byte offset of /a's single directory block.
        let (block_off, block_size) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let root = r.inode(2).unwrap();
            let a_ino = r
                .read_dir(&root)
                .unwrap()
                .into_iter()
                .find(|e| e.name == b"a")
                .unwrap()
                .inode;
            let a_inode = r.inode(a_ino).unwrap();
            let bs = 1024usize << r.superblock().log_block_size;
            let start = r.extent_leaves(&a_inode).unwrap()[0].start;
            (start as usize * bs, bs)
        };

        // Repoint the "b" directory entry at the root inode (2).
        let mut off = block_off;
        let end = block_off + block_size;
        loop {
            let rec_len = u16::from_le_bytes([bytes[off + 4], bytes[off + 5]]) as usize;
            assert!(
                rec_len >= 8 && off + rec_len <= end,
                "walked a valid dir block"
            );
            let name_len = bytes[off + 6] as usize;
            if name_len == 1 && bytes[off + 8] == b'b' {
                bytes[off..off + 4].copy_from_slice(&2u32.to_le_bytes());
                break;
            }
            off += rec_len;
        }

        // A strict read refuses the tree: an ext directory has one name, and /a/b names the
        // root, which the tree already reaches.
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(matches!(
            r.walk(),
            Err(ReadError::RepeatedDirectory { inode: 2 })
        ));

        // A lenient one terminates (an unbounded walk would return the depth-cap error) and
        // yields each directory once; /a/b resolves to the root and is not descended again.
        let mut r = Reader::open_with(
            std::io::Cursor::new(&bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let tree = r.walk().unwrap();
        let paths: Vec<&[u8]> = tree.iter().map(|e| e.path.as_slice()).collect();
        assert!(paths.contains(&b"/a".as_slice()));
        assert!(paths.contains(&b"/a/b".as_slice()));
        assert_eq!(
            paths.iter().filter(|p| **p == b"/a").count(),
            1,
            "the cycle did not multiply entries"
        );
    }

    #[test]
    fn the_walk_names_the_inode_each_path_points_at() {
        // Two names for one file and two files with identical contents are different
        // filesystems, and only the inode number tells them apart: the inodes themselves
        // are byte-identical in the second case. A consumer reconstructing hard links
        // works from the number, so the walk yields it.
        let time = Timestamp::from_secs(1_700_000_000);
        let m = Metadata::new(0o644, time);
        let src = TreeBuilder::new()
            .file(b"/original".to_vec(), b"shared".to_vec(), m)
            .hardlink(b"/link".to_vec(), b"/original".to_vec(), m)
            .file(b"/twin".to_vec(), b"shared".to_vec(), m);
        let image = format(src, 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let by_path: std::collections::BTreeMap<Vec<u8>, u32> = r
            .walk()
            .unwrap()
            .into_iter()
            .map(|e| (e.path, e.number))
            .collect();
        assert_eq!(
            by_path[&b"/link".to_vec()],
            by_path[&b"/original".to_vec()],
            "a hard link is the same inode under a second name"
        );
        assert_ne!(
            by_path[&b"/twin".to_vec()],
            by_path[&b"/original".to_vec()],
            "identical contents are not the same file"
        );

        // The entry's inode is the one its number names, so a consumer need not fetch it
        // again to act on what the walk handed back.
        let entry = r
            .walk()
            .unwrap()
            .into_iter()
            .find(|e| e.path == b"/original")
            .expect("the file is in the tree");
        assert_eq!(r.inode(entry.number).unwrap(), entry.inode);
        assert_eq!(entry.inode.links_count, 2, "the link is counted");
    }

    #[test]
    fn walk_descends_a_tree_nested_past_any_recursion_cap() {
        // A legitimate acyclic tree can nest arbitrarily deep, and the walk must reach
        // the bottom of it. The descent is an explicit stack, not recursion, so depth is
        // bounded by the image rather than a fixed frame count.
        let time = Timestamp::from_secs(1_700_000_000);
        let depth = 200usize;
        let mut src = TreeBuilder::new();
        let mut path = Vec::new();
        for i in 0..depth {
            path.extend_from_slice(format!("/d{i:03}").as_bytes());
            src = src.directory(path.clone(), Metadata::new(0o755, time));
        }
        // A file at the very bottom, so the deepest level carries a name to find.
        let mut leaf = path.clone();
        leaf.extend_from_slice(b"/leaf");
        src = src.file(leaf.clone(), b"deep\n".to_vec(), Metadata::new(0o644, time));
        let bytes = format(src, 64 * MIB, opts()).unwrap().into_bytes();

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let paths: Vec<Vec<u8>> = r
            .walk()
            .expect("a deep tree walks in full")
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert!(
            paths.contains(&leaf),
            "the entry {depth} levels down was not reached"
        );
        // The whole chain is present exactly once: the `depth` nested directories plus
        // the leaf, counted apart from the other names an image carries (`/lost+found`).
        let in_chain = paths.iter().filter(|p| p.starts_with(b"/d000")).count();
        assert_eq!(
            in_chain,
            depth + 1,
            "every directory in the chain and the leaf appears exactly once"
        );
        // The chain is present at every level, in depth order.
        for i in 0..depth {
            let mut prefix = Vec::new();
            for j in 0..=i {
                prefix.extend_from_slice(format!("/d{j:03}").as_bytes());
            }
            assert!(
                paths.contains(&prefix),
                "level {i} is missing from the walk"
            );
        }
    }

    /// A merged-`/usr` tree, as every current Linux distribution ships: the directories
    /// live under `/usr` and the classic paths are symbolic links into it.
    fn merged_usr() -> TreeBuilder {
        let t = Timestamp::from_secs(1_700_000_000);
        let m = |mode| Metadata::new(mode, t);
        TreeBuilder::new()
            .directory(b"/usr".to_vec(), m(0o755))
            .directory(b"/usr/lib".to_vec(), m(0o755))
            .directory(b"/usr/lib/modules".to_vec(), m(0o755))
            .file(
                b"/usr/lib/modules/vmlinuz".to_vec(),
                b"not really a kernel".to_vec(),
                m(0o644),
            )
            .directory(b"/etc".to_vec(), m(0o755))
            .file(
                b"/etc/fstab".to_vec(),
                b"/ ext4 defaults\n".to_vec(),
                m(0o644),
            )
            .symlink(b"/lib".to_vec(), b"usr/lib".to_vec(), m(0o777))
            .symlink(
                b"/absolute".to_vec(),
                b"/usr/lib/modules".to_vec(),
                m(0o777),
            )
            // The other shape a distribution's tree has: a relative target that ascends out
            // of the directory holding the link before it descends again.
            .symlink(b"/usr/lib64".to_vec(), b"../lib".to_vec(), m(0o777))
            // A cycle, and a link to nowhere.
            .symlink(b"/loop_a".to_vec(), b"loop_b".to_vec(), m(0o777))
            .symlink(b"/loop_b".to_vec(), b"loop_a".to_vec(), m(0o777))
            .symlink(b"/dangling".to_vec(), b"nowhere".to_vec(), m(0o777))
    }

    #[test]
    fn lookup_follows_a_symlink_into_merged_usr() {
        let image = format(merged_usr(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        // The path that matters: /lib/modules exists only through the link.
        let (through_link, _) = r.lookup(b"/lib/modules").expect("/lib/modules resolves");
        let (direct, _) = r.lookup(b"/usr/lib/modules").expect("/usr/lib/modules");
        assert_eq!(through_link, direct, "the link reaches the same inode");

        // And the file under it reads.
        let (_, inode) = r.lookup(b"/lib/modules/vmlinuz").unwrap();
        assert_eq!(r.read_data(&inode).unwrap(), b"not really a kernel");

        // An absolute target restarts at this filesystem's root, not the host's.
        let (abs, _) = r.lookup(b"/absolute").expect("/absolute resolves");
        assert_eq!(abs, direct);

        // A leading slash is optional, and `.` and empty components are skipped.
        assert_eq!(r.lookup(b"lib/modules").unwrap().0, direct);
        assert_eq!(r.lookup(b"//lib/./modules/").unwrap().0, direct);

        // The root is the root.
        assert_eq!(r.lookup(b"/").unwrap().0, 2);
    }

    #[test]
    fn a_parent_component_ascends_whether_a_caller_wrote_it_or_a_link_stored_it() {
        let image = format(merged_usr(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
        let (direct, _) = r.lookup(b"/usr/lib/modules").expect("/usr/lib/modules");

        for path in [
            // Written by the caller.
            &b"/usr/lib/../lib/modules"[..],
            b"/etc/../usr/lib/modules",
            // Stored in the image, which is the case a distribution's `/usr/lib64` is: the
            // target ascends out of `/usr` and comes back down into it.
            b"/usr/lib64/modules",
            // And an ascent out of an expansion rather than out of what the caller wrote —
            // the link is reached through another link.
            b"/lib/modules/../modules",
        ] {
            assert_eq!(
                r.lookup(path).map(|(number, _)| number),
                Ok(direct),
                "{}",
                String::from_utf8_lossy(path)
            );
        }

        // At the root there is nothing to ascend to, so a run of them stays there rather
        // than naming anything outside the image — however many a caller writes, and
        // whether the resolution started there or climbed back to it.
        for path in [&b"/.."[..], b"/../..", b"..", b"/usr/lib/../../../.."] {
            assert_eq!(
                r.lookup(path).map(|(number, _)| number),
                Ok(ROOT_INO),
                "{}",
                String::from_utf8_lossy(path)
            );
        }
        assert_eq!(r.lookup(b"/../etc/fstab").map(|(n, _)| n), {
            r.lookup(b"/etc/fstab").map(|(n, _)| n)
        });

        // An ascent is a component like any other, so one below a file is the same refusal
        // any other component below one gets.
        assert!(matches!(
            r.lookup(b"/etc/fstab/.."),
            Err(ReadError::NotADirectory { .. })
        ));
    }

    #[test]
    fn lookup_no_follow_stops_at_the_link() {
        let image = format(merged_usr(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        let (_, link) = r.lookup_no_follow(b"/lib").expect("/lib as a link");
        assert_eq!(link.mode & 0o170000, 0o120000, "it is a symlink");
        assert_eq!(r.read_symlink(&link).unwrap(), b"usr/lib");

        // Following, the same path is the directory it points at.
        let (_, dir) = r.lookup(b"/lib").expect("/lib followed");
        assert_eq!(dir.mode & 0o170000, 0o040000, "it is a directory");

        // A link in a non-final component is followed either way — a path cannot
        // continue through a link without going where it points.
        assert_eq!(
            r.lookup_no_follow(b"/lib/modules").unwrap().0,
            r.lookup(b"/usr/lib/modules").unwrap().0
        );
    }

    #[test]
    fn lookup_bounds_a_symlink_cycle_and_names_what_is_missing() {
        let image = format(merged_usr(), 64 * MIB, opts()).unwrap();
        let mut r = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();

        // A cycle terminates as a loop rather than running forever.
        assert!(matches!(
            r.lookup(b"/loop_a"),
            Err(ReadError::SymlinkLoop { .. })
        ));
        // A link to nothing, and a name that is not there, are both "not found".
        assert!(matches!(
            r.lookup(b"/dangling"),
            Err(ReadError::NotFound { .. })
        ));
        assert!(matches!(
            r.lookup(b"/nope"),
            Err(ReadError::NotFound { .. })
        ));
        // Walking *through* a non-directory is not the same as not finding it.
        assert!(matches!(
            r.lookup(b"/etc/fstab/deeper"),
            Err(ReadError::NotADirectory { .. })
        ));
        // The link itself is still reachable without following it.
        assert!(r.lookup_no_follow(b"/loop_a").is_ok());
    }

    #[test]
    fn a_reserved_inode_without_an_extra_area_verifies_on_its_low_half_alone() {
        // `mke2fs` leaves the reserved inodes at `i_extra_isize = 0`, so they store only
        // `l_i_checksum_lo`. Reproduce that here — set inode 1's extra area to zero and
        // recompute its checksum the way the kernel does — and the verifier must accept
        // it. Comparing a full 32-bit computed value against a stored half rejects seven
        // healthy inodes on every filesystem `mke2fs` ever wrote.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();

        let (table, inode_size, csum) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let table = r.group_descriptor(0).unwrap().inode_table as usize;
            let csum = r.checksummer();
            (table, r.superblock().inode_size as usize, csum)
        };
        let off = table * 4096; // inode 1 is the first entry

        // Zero the extra area, so the inode declares none and carries no high half.
        bytes[off + 0x80..off + inode_size].fill(0);
        put_u16(&mut bytes[off..], Inode::CHECKSUM_LO_OFFSET, 0);
        // Stamped through the same recipe the writer and the reader use, so what this
        // fixture asserts is the reader's handling of a missing high half rather than this
        // test's own transcription of the fold.
        let c = recipe::inode(&csum, 1, 0, &bytes[off..off + inode_size], false);
        put_u16(&mut bytes[off..], Inode::CHECKSUM_LO_OFFSET, c as u16);

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert_eq!(
            r.inode(1).unwrap().extra_isize,
            0,
            "the inode declares no extra area"
        );
        let report = r.scan();
        assert!(
            report.is_clean(),
            "an inode storing only its low checksum half was rejected: {:?}",
            report.anomalies()
        );
        r.verify_checksums()
            .expect("and the strict verifier accepts it too");
    }

    #[test]
    fn a_field_this_crate_does_not_model_does_not_break_the_inode_checksum() {
        // The kernel writes `l_i_version` (0x24) on every inode update, and this crate
        // does not model it. A checksum recomputed from a re-serialized `Inode` would
        // zero it and reject every inode of any filesystem that has ever been mounted.
        // Verifying against the inode's own bytes is what makes that a non-event.
        let image = format(TreeBuilder::new(), 64 * MIB, opts()).unwrap();
        let mut bytes = image.into_bytes();

        let (table, inode_size, csum) = {
            let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
            let table = r.group_descriptor(0).unwrap().inode_table as usize;
            let csum = r.checksummer();
            (table, r.superblock().inode_size as usize, csum)
        };
        // Inode 2, the root.
        let off = table * 4096 + inode_size;

        crate::ondisk::put_u32(&mut bytes[off..], 0x24, 0xdead_beef); // l_i_version
        put_u16(&mut bytes[off..], Inode::CHECKSUM_LO_OFFSET, 0);
        put_u16(&mut bytes[off..], Inode::CHECKSUM_HI_OFFSET, 0);
        let c = recipe::inode(&csum, 2, 0, &bytes[off..off + inode_size], true);
        put_u16(&mut bytes[off..], Inode::CHECKSUM_LO_OFFSET, c as u16);
        put_u16(
            &mut bytes[off..],
            Inode::CHECKSUM_HI_OFFSET,
            (c >> 16) as u16,
        );

        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        let report = r.scan();
        assert!(
            report.is_clean(),
            "an inode carrying a field this crate does not model was rejected: {:?}",
            report.anomalies()
        );
    }

    // -- what a read costs ------------------------------------------------------------------
    //
    // These pin the shape of the reads a walk and a file read issue, not their count on one
    // build: the count moves with the tree, and the shape is the property.

    use crate::io::Counting;

    /// A tree shaped like a small root filesystem: directories two deep, a few hundred
    /// files from empty to twenty kilobytes, and two files long enough to span several runs.
    fn read_cost_image() -> Vec<u8> {
        let time = Timestamp::from_secs(1_700_000_000);
        let mut tree = TreeBuilder::new();
        for d in 0..8u32 {
            tree = tree.directory(format!("/d{d}").into_bytes(), Metadata::new(0o755, time));
            for s in 0..3u32 {
                tree = tree.directory(
                    format!("/d{d}/s{s}").into_bytes(),
                    Metadata::new(0o755, time),
                );
                for f in 0..20u32 {
                    let len = ((d * 61 + s * 17 + f * 389) % 20_000) as usize;
                    let byte = (d + s + f) as u8;
                    tree = tree.file(
                        format!("/d{d}/s{s}/f{f}").into_bytes(),
                        vec![byte; len],
                        Metadata::new(0o644, time),
                    );
                }
            }
        }
        let long = |len: usize| (0..len).map(|i| (i / 4096) as u8).collect::<Vec<u8>>();
        tree = tree
            .file(
                b"/long1".to_vec(),
                long((1 << 20) + 5),
                Metadata::new(0o644, time),
            )
            .file(
                b"/long2".to_vec(),
                long(3 << 20),
                Metadata::new(0o644, time),
            );
        format(tree, 64 * MIB, opts()).unwrap().into_bytes()
    }

    #[test]
    fn a_walk_reads_no_byte_twice() {
        // A walk reads each inode's group descriptor and then the inode, and a table block
        // serves many of both. With the table blocks the walk touches all held, every byte
        // the walk needs is fetched once: no block is asked for twice and no read overlaps
        // another. The domain is a tree whose touched table blocks fit the default cache,
        // which a few hundred inodes do.
        let (source, reads) = Counting::new(read_cost_image());
        let mut r = Reader::open(source).unwrap();
        reads.borrow_mut().clear();
        let entries = r.walk().unwrap();
        assert!(
            entries.len() > 500,
            "the walk reached {} entries",
            entries.len()
        );

        let mut spans: Vec<(u64, u64)> = reads
            .borrow()
            .iter()
            .map(|&(at, len)| (at, at + len as u64))
            .collect();
        spans.sort_unstable();
        for pair in spans.windows(2) {
            assert!(
                pair[0].1 <= pair[1].0,
                "the walk read {:?} and then {:?} again",
                pair[0],
                pair[1]
            );
        }
        // And a table block is a read, not sixteen: there are far fewer reads than entries.
        assert!(
            spans.len() * 4 < entries.len(),
            "{} reads for {} entries",
            spans.len(),
            entries.len()
        );
    }

    /// Root each of the inodes `numbers` of `bytes`, a 4 KiB-block image, at one tree of two
    /// index nodes over 680 leaves, each leaf a run of one-block uninitialized extents at every
    /// other logical block, and give each a size of none. Answers where the tree is, and how
    /// many blocks it takes.
    fn rooted_at_one_tree(bytes: &mut [u8], numbers: &[u32]) -> (std::ops::Range<u64>, u64) {
        let bs = 4096usize;
        let per = (bs - 12) / 12;
        let last = bytes.len() / bs - 1;
        let header = |node: &mut [u8], entries: usize, max: usize, depth: u16| {
            put_u16(node, 0, 0xf30a);
            put_u16(node, 2, entries as u16);
            put_u16(node, 4, max as u16);
            put_u16(node, 6, depth);
        };
        let first_of = |k: usize| (1 + 2 * per * k) as u32;
        let leaf_block = |k: usize| last - k;
        let index_block = |i: usize| last - 2 * per - i;
        for k in 0..2 * per {
            let node = &mut bytes[leaf_block(k) * bs..][..bs];
            node.fill(0);
            header(node, per, per, 0);
            for j in 0..per {
                let at = 12 + 12 * j;
                crate::ondisk::put_u32(node, at, first_of(k) + 2 * j as u32);
                put_u16(node, at + 4, 0x8001);
                crate::ondisk::put_u32(node, at + 8, 100);
            }
        }
        for i in 0..2 {
            let node = &mut bytes[index_block(i) * bs..][..bs];
            node.fill(0);
            header(node, per, per, 1);
            for j in 0..per {
                let at = 12 + 12 * j;
                crate::ondisk::put_u32(node, at, first_of(per * i + j));
                crate::ondisk::put_u32(node, at + 4, leaf_block(per * i + j) as u32);
            }
        }
        let mut root = [0u8; 60];
        header(&mut root, 2, 4, 2);
        for i in 0..2 {
            crate::ondisk::put_u32(&mut root, 12 + 12 * i, first_of(per * i));
            crate::ondisk::put_u32(&mut root, 16 + 12 * i, index_block(i) as u32);
        }
        for &number in numbers {
            let at = inode_offset(bytes, number);
            bytes[at + Inode::BLOCK_OFFSET..][..60].copy_from_slice(&root);
            set_size(bytes, number, 0);
        }
        let tree = (index_block(1) * bs) as u64..((last + 1) * bs) as u64;
        (tree, (2 * per + 2) as u64)
    }

    /// How many of the reads a lenient walk of `bytes` asks for fall in `tree`, and how many
    /// deviations it met.
    fn walked_reads(bytes: &[u8], tree: &std::ops::Range<u64>) -> (u64, u64) {
        let (source, reads) = Counting::new(bytes.to_vec());
        let options = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut r = Reader::open_with(source, &options).unwrap();
        r.walk().expect("a lenient walk");
        let met = r.passed_deviations().met();
        let reads = reads
            .borrow()
            .iter()
            .filter(|&&(at, _)| tree.contains(&at))
            .count() as u64;
        (reads, met)
    }

    #[test]
    fn a_tree_many_files_root_at_is_read_once_by_their_size_checks() {
        // Each file's size check reads its map's tail to say no block past the size holds
        // data, and a tail of uninitialized blocks is read whole to say it. A block belongs to
        // one map, so where thirty files root at one tree, the first check reads it and every
        // later one stops at the first block another file's map holds: a strict walk refuses
        // the second file, and a lenient one keeps it for each and reads the tree once.
        let time = Timestamp::from_secs(1_700_000_000);
        let files = 30;
        let mut src = TreeBuilder::new();
        for i in 0..files {
            src = src.file(
                format!("/f{i:02}").into_bytes(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            );
        }
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let numbers: Vec<u32> = {
            let mut r = leniently(&bytes);
            (0..files)
                .map(|i| r.lookup(format!("/f{i:02}").as_bytes()).unwrap().0)
                .collect()
        };
        let (tree, nodes) = rooted_at_one_tree(&mut bytes, &numbers);
        let mut r = Reader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert!(
            matches!(r.walk(), Err(ReadError::MappingBlockShared { .. })),
            "a strict walk refuses a map another file's holds"
        );
        let (reads, met) = walked_reads(&bytes, &tree);
        assert_eq!(met, files as u64 - 1, "one for each file past the first");
        assert!(reads <= nodes, "{reads} reads of a tree of {nodes} blocks");

        // One file reached by thirty names is one map, read once and sound.
        let mut src =
            TreeBuilder::new().file(b"/h".to_vec(), b"x".to_vec(), Metadata::new(0o644, time));
        for i in 1..files {
            src = src.hardlink(
                format!("/h{i:02}").into_bytes(),
                b"/h".to_vec(),
                Metadata::new(0o644, time),
            );
        }
        let mut bytes = format(src, 64 * MIB, opts_no_csum()).unwrap().into_bytes();
        let number = leniently(&bytes).lookup(b"/h").unwrap().0;
        let (tree, nodes) = rooted_at_one_tree(&mut bytes, &[number]);
        assert_eq!(
            Reader::open(std::io::Cursor::new(&bytes))
                .unwrap()
                .walk()
                .unwrap()
                .len(),
            files + 1
        );
        let (reads, met) = walked_reads(&bytes, &tree);
        assert_eq!(met, 0);
        assert!(reads <= nodes, "{reads} reads of a tree of {nodes} blocks");
    }

    #[test]
    fn a_larger_table_cache_never_asks_for_more() {
        // The cache gives up the least recently used block first, and that is a stack
        // algorithm: what a larger cache holds is a superset of what a smaller one holds at
        // every step, so it can never miss where the smaller one hits. Measured over the
        // walk and a stat of every path, at sizes from none to more than the tree needs.
        let bytes = read_cost_image();
        let mut counts = Vec::new();
        for capacity in [0usize, 1, 2, 4, 8, 16, 64] {
            let (source, reads) = Counting::new(bytes.clone());
            let mut r = Reader::open(source).unwrap().with_table_capacity(capacity);
            reads.borrow_mut().clear();
            let entries = r.walk().unwrap();
            for entry in &entries {
                r.lookup(&entry.path).unwrap();
            }
            counts.push((capacity, reads.borrow().len()));
        }
        for pair in counts.windows(2) {
            assert!(pair[1].1 <= pair[0].1, "{counts:?}");
        }
        // Holding the tables takes away the two reads per inode; what stays is each lookup
        // reading the directories along its path, which are not held. So at least half go.
        let (none, held) = (counts[0].1, counts[counts.len() - 1].1);
        assert!(
            held * 2 < none,
            "holding the tables cut {none} reads only to {held}"
        );
    }

    #[test]
    fn a_file_is_read_a_run_at_a_time() {
        // Blocks that sit next to each other on disk are one request, up to the run limit,
        // whether the file is streamed whole or read through a window. So a streamed file
        // costs exactly as many reads as its map has runs of data.
        let (source, reads) = Counting::new(read_cost_image());
        let mut r = Reader::open(source).unwrap();
        let max = r.max_run_blocks();
        let mut files = 0;
        for entry in r.walk().unwrap() {
            if entry.inode.mode & 0o170000 != 0o100000 || entry.inode.size == 0 {
                continue;
            }
            let blocks = usize::try_from(entry.inode.size.div_ceil(r.block_size as u64)).unwrap();
            let map = r
                .map_window(&entry.inode, 0, blocks, &mut Vec::new())
                .unwrap();
            let expected = runs(&map, max).iter().filter(|run| run.phys != 0).count();
            reads.borrow_mut().clear();
            let mut sink = Vec::new();
            r.read_data_to(&entry.inode, &mut sink).unwrap();
            assert_eq!(
                reads.borrow().len(),
                expected,
                "{}: {} bytes",
                String::from_utf8_lossy(&entry.path),
                entry.inode.size
            );
            files += 1;
        }
        assert!(files > 400, "{files} files read");

        // The long files span runs: 3 MiB at 4 KiB blocks is twelve runs of 256 KiB, read
        // through a window as well as whole.
        let (_, long) = r.lookup(b"/long2").unwrap();
        reads.borrow_mut().clear();
        let mut buf = vec![0u8; 1 << 20];
        let filled = r.read_into(&long, 4096 * 3 + 7, &mut buf).unwrap();
        assert_eq!(filled, 1 << 20);
        assert!(reads.borrow().len() <= 5, "{:?}", reads.borrow());
        let whole = r.read_data(&long).unwrap();
        assert_eq!(&buf[..], &whole[4096 * 3 + 7..4096 * 3 + 7 + (1 << 20)]);
    }

    #[test]
    fn a_mapping_block_a_file_names_twice_is_refused_wherever_the_reads_meet_it() {
        // A 6 MiB file at 1 KiB blocks, whose double-indirect block names its first
        // single-indirect block again 20 slots on. The two places are 5,120 blocks apart, so no
        // one window of a streamed read holds both, and the bytes at the second are the
        // first's.
        let time = Timestamp::from_secs(1_700_000_000);
        let mut options = opts().profile(crate::feature::Profile::Ext3);
        options.feature = options.feature.with_block_size(1024);
        let content: Vec<u8> = (0..6u32 << 18).flat_map(u32::to_le_bytes).collect();
        let source =
            TreeBuilder::new().file(b"/f".to_vec(), content.clone(), Metadata::new(0o644, time));
        let sound = format(source, 32 * MIB, options).unwrap().into_bytes();
        let mut r = Reader::open(std::io::Cursor::new(&sound)).unwrap();
        let (number, inode) = r.lookup(b"/f").unwrap();
        let double = get_u32(&inode.block, 13 * 4) as usize * 1024;
        let mut bytes = sound.clone();
        let shared = get_u32(&bytes, double);
        crate::ondisk::put_u32(&mut bytes, double + 20 * 4, shared);
        let met = |e: &ReadError| matches!(e, ReadError::MappingBlockShared { block } if *block == u64::from(shared));

        // The scan names it, and every read of the content refuses it: whole, streamed, and in
        // pieces, forward and backward.
        let second = (12 + 256 + 20 * 256) * 1024;
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let options = OpenOptions::new().policy(policy);
            let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &options).unwrap();
            assert!(!r.scan().is_clean());
            let inode = r.inode(number).unwrap();
            assert!(met(&r.read_data(&inode).unwrap_err()));
            let mut out = Vec::new();
            assert!(met(&r.read_data_to(&inode, &mut out).unwrap_err()));
            assert!(out.len() < second && content.starts_with(&out));
            for backward in [false, true] {
                let mut r = Reader::open_with(std::io::Cursor::new(&bytes), &options).unwrap();
                let mut offsets: Vec<u64> = (0..content.len() as u64).step_by(65_536).collect();
                if backward {
                    offsets.reverse();
                }
                let mut buf = vec![0; 65_536];
                let mut refused = 0;
                for at in offsets {
                    match r.read_into(&inode, at, &mut buf) {
                        Ok(_) => {}
                        Err(e) if met(&e) => refused += 1,
                        Err(e) => panic!("{at}: {e}"),
                    }
                }
                // The 256 KiB the block maps, at one of its two places.
                assert!((4..=5).contains(&refused), "{refused}");
            }
        }

        // The sound file reads in any order and as often as it is asked for, its mapping blocks
        // each met at the one place they have.
        let mut buf = vec![0; 65_536];
        for at in [5 << 20, 0, 3 << 20, 5 << 20, 1 << 20] {
            let filled = r.read_into(&inode, at as u64, &mut buf).unwrap();
            assert_eq!(&buf[..filled], &content[at..at + filled]);
        }
    }

    #[test]
    fn runs_join_adjacent_blocks_and_nothing_else() {
        // Holes join holes, adjacent blocks join, and a run stops at the limit.
        let map = [10, 11, 12, 0, 0, 20, 22, 23, 24, 25, 0, 30];
        let got: Vec<(usize, u64, usize)> = runs(&map, 3)
            .iter()
            .map(|r| (r.at, r.phys, r.len))
            .collect();
        assert_eq!(
            got,
            vec![
                (0, 10, 3),
                (3, 0, 2),
                (5, 20, 1),
                (6, 22, 3),
                (9, 25, 1),
                (10, 0, 1),
                (11, 30, 1),
            ]
        );
        // A limit of zero is taken as one, and the last block of the address space joins
        // nothing past it.
        assert_eq!(runs(&[5, 6], 0).len(), 2);
        assert_eq!(runs(&[u64::MAX, 0], 8).len(), 2);
        assert!(runs(&[], 8).is_empty());
    }

    #[test]
    fn a_source_cut_short_fails_where_a_block_at_a_time_read_does() {
        // Reading whole runs and whole table blocks changes how often the source is asked,
        // never what a read returns or how it fails. A source cut short in the middle of a
        // file's run still writes the blocks before the cut and names the first block past
        // it; one cut short just past an inode, inside its table block, still reads the
        // inode.
        let bytes = read_cost_image();
        let mut r = Reader::open(std::io::Cursor::new(bytes.clone())).unwrap();
        let (_, long) = r.lookup(b"/long2").unwrap();
        let map = r.map_window(&long, 0, 8, &mut Vec::new()).unwrap();
        let bs = r.block_size;
        // Cut after the fifth block of the file.
        let cut = usize::try_from(map[5]).unwrap() * bs;
        // A strict open refuses a filesystem its source does not hold all of; a lenient one
        // reads what it does hold.
        assert!(matches!(
            Reader::open(std::io::Cursor::new(&bytes[..cut])),
            Err(ReadError::SourceTooShort { .. })
        ));
        let mut short = Reader::open_with(
            std::io::Cursor::new(bytes[..cut].to_vec()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        let kept = short.passed_deviations().findings();
        assert!(
            kept.iter().any(|f| f.detail.contains("its source holds")),
            "{kept:?}"
        );
        let mut sink = Vec::new();
        let err = short.read_data_to(&long, &mut sink).unwrap_err();
        assert!(
            matches!(err, ReadError::OutOfRange { what: "block", index } if index == map[5]),
            "{err:?}"
        );
        assert_eq!(
            sink.len(),
            5 * bs,
            "the five blocks before the cut were written"
        );
        assert_eq!(sink, r.read_data(&long).unwrap()[..5 * bs]);

        // The last inode the tree uses, with the source ending on its final byte.
        let last = r.walk().unwrap().iter().map(|e| e.number).max().unwrap();
        let group = (last - 1) / r.sb.inodes_per_group;
        let index = u64::from((last - 1) % r.sb.inodes_per_group);
        let table = r.group_descriptor(group).unwrap().inode_table;
        let isize = u64::from(r.sb.inode_size);
        let end = usize::try_from(table * bs as u64 + (index + 1) * isize).unwrap();
        assert_ne!(end % bs, 0, "the cut falls inside a table block");
        let mut short = Reader::open_with(
            std::io::Cursor::new(bytes[..end].to_vec()),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .unwrap();
        assert_eq!(short.inode(last).unwrap(), r.inode(last).unwrap());
    }
}
