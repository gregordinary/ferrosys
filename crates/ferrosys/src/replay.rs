//! Recovering a jbd2 log without writing it: which home blocks a recovery rewrites, and
//! where in the image the copy each one takes sits.
//!
//! A filesystem that was not unmounted cleanly carries `needs_recovery`, and its log holds
//! committed transactions whose blocks have not reached their homes. [`plan`] walks that log
//! and decides what a recovery would apply, and the reader lays the answer over every read
//! it makes. Nothing is written: the plan names, for each home block, the block in the image
//! that holds the copy recovery would put there.
//!
//! # Purity
//!
//! The planner reads through a [`Log`] it is handed and nothing else, and it decides
//! everything from what that returns. It visits no more blocks than the journal spans however
//! its fields are set, and the reader bounds that span by the blocks its image holds. What it
//! allocates follows the records it visits: a tag per log block, and a block a transaction
//! revokes once however many of its revoke records name it.
//!
//! # Where the rules come from
//!
//! The layouts, the flag values, and three rules are the jbd2 documentation's: a revoke
//! record stops an earlier copy of its block from applying, a transaction without a sound
//! commit record is discarded, and an escaped block has its first four bytes restored to the
//! magic. Everything else here is the behaviour of e2fsprogs's recovery, observed by writing
//! logs of every shape and replaying them, and this module reproduces what was observed:
//!
//! - a tag is 16 bytes under `csum_v3`; 8 bytes otherwise, 12 under `64bit`, and two more
//!   under `csum_v2`; and the 16-byte UUID follows any tag without the same-UUID flag;
//! - the log continues at `s_first` after the journal's last block;
//! - a revoke record cancels the copies of its block in its own transaction and every one
//!   before it;
//! - the log ends at the first block whose magic or sequence is not the expected one, and at
//!   a commit block whose checksum does not hold, which discards that transaction and every
//!   one after it;
//! - copies apply in log order, a copy whose checksum does not hold is skipped, and the copy
//!   before it stands;
//! - a descriptor or revoke block whose checksum does not hold, in a transaction that
//!   commits, stops recovery before anything is applied; in a last transaction that does not
//!   commit, it is discarded with the transaction and the ones before it are recovered.
//!
//! What this module does not compute is refused by name rather than guessed at. The version 1
//! commit checksum is one: the pinned `debugfs` writes it on a filesystem without
//! `metadata_csum` and the pinned `e2fsck` recovers such a log (observed), and its
//! computation is one this module does not hold. The others are forms no pinned tool
//! produces a log in: asynchronous commits, fast commits, a deleted-block tag, both checksum
//! versions at once, and any journal feature this module does not name.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::bytes::{get_u32_be, get_u64_be};
use crate::crc32c::crc32c;
use crate::journal::{
    self, BLOCKTYPE_COMMIT, BLOCKTYPE_DESCRIPTOR, BLOCKTYPE_REVOKE, COMPAT_CHECKSUM, CRC32C_CHKSUM,
    DEFAULT_FAST_COMMIT_BLOCKS, INCOMPAT_64BIT, INCOMPAT_ASYNC_COMMIT, INCOMPAT_CSUM_V2,
    INCOMPAT_CSUM_V3, INCOMPAT_FAST_COMMIT, INCOMPAT_REVOKE, JBD2_MAGIC, JBD2_SUPERBLOCK_V1,
    JBD2_SUPERBLOCK_V2, MIN_JOURNAL_BLOCKS, TAG_DELETED, TAG_ESCAPED, TAG_LAST, TAG_SAME_UUID,
    offset,
};
use crate::read::ReadError;

/// The size of a block header: magic, block type, and sequence, each a big-endian word.
const HEADER: usize = 12;

/// The size of the checksum tail a descriptor or revoke block carries under `csum_v2` or
/// `csum_v3`.
const TAIL: usize = 4;

/// Where the commit block's checksum sits (`h_chksum[0]`).
const COMMIT_CHECKSUM: usize = 0x10;

/// Where a revoke block's byte count sits (`r_count`), and where its records begin.
const REVOKE_COUNT: usize = 0x0c;
const REVOKE_RECORDS: usize = 0x10;

/// The 16-byte UUID that follows a tag without the same-UUID flag.
const TAG_UUID: usize = 16;

/// The blocks of a journal, as the reader that holds the image reaches them.
pub(crate) trait Log {
    /// The block of the image that holds log block `n`.
    fn locate(&mut self, n: u32) -> Result<u64, ReadError>;
    /// The bytes of log block `n`, as the image holds them.
    fn read(&mut self, n: u32) -> Result<Vec<u8>, ReadError>;
    /// [`read`](Self::read), for a block that says what the log holds and where it ends.
    fn read_record(&mut self, n: u32) -> Result<Vec<u8>, ReadError> {
        self.read(n)
    }
}

/// What a recovery would apply: for each home block, where the copy it takes sits.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    /// Home block to the copy recovery puts there.
    pub copies: BTreeMap<u64, Copy>,
    /// Committed transactions in the log.
    pub transactions: u32,
    /// Copies skipped because their checksum does not hold, in log order.
    pub skipped: Vec<Skipped>,
    /// The last home block any copy names, skipped or not, and the log block its copy is in.
    highest: Option<(u64, u32)>,
}

impl Replay {
    /// Hold every home block the copies name to a filesystem of `fs_blocks` blocks.
    ///
    /// # Errors
    ///
    /// [`ReadError::JournalMalformed`] where a copy names a block past it.
    pub(crate) fn hold_to(&self, fs_blocks: u64) -> Result<(), ReadError> {
        match self.highest {
            Some((home, at)) if home >= fs_blocks => {
                Err(malformed(at, "a copy of a block past the filesystem"))
            }
            _ => Ok(()),
        }
    }
}

/// The copy a home block takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Copy {
    /// The block of the image holding it.
    pub at: u64,
    /// Whether its first four bytes were logged as zeroes in place of the magic, and are to
    /// be put back.
    pub escaped: bool,
}

/// A copy a recovery skips, because its checksum does not hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Skipped {
    /// The home block it would have rewritten.
    pub home: u64,
    /// The transaction it was logged in.
    pub sequence: u32,
    /// The checksum its tag records.
    pub stored: u32,
    /// The checksum its bytes compute to.
    pub computed: u32,
}

impl From<Skipped> for ReadError {
    fn from(skipped: Skipped) -> Self {
        ReadError::JournalCopyChecksum {
            block: skipped.home,
            sequence: skipped.sequence,
            stored: skipped.stored,
            computed: skipped.computed,
        }
    }
}

/// Which checksums the log carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Checksums {
    None,
    V2,
    V3,
}

/// What the journal superblock says about the log's shape.
struct Layout {
    max_len: u32,
    first: u32,
    checksums: Checksums,
    wide: bool,
    seed: u32,
}

impl Layout {
    /// A tag's size, the UUID that may follow it aside.
    fn tag_size(&self) -> usize {
        match self.checksums {
            Checksums::V3 => 16,
            Checksums::V2 => 10 + if self.wide { 4 } else { 0 },
            Checksums::None => 8 + if self.wide { 4 } else { 0 },
        }
    }

    /// Where the room for tags or records ends in a block of `len` bytes.
    fn body_end(&self, len: usize) -> usize {
        match self.checksums {
            Checksums::None => len,
            Checksums::V2 | Checksums::V3 => len.saturating_sub(TAIL),
        }
    }

    /// The log block after `n`: the next one, or `s_first` after the journal's last.
    fn next(&self, n: u32) -> u32 {
        if n.saturating_add(1) >= self.max_len {
            self.first
        } else {
            n + 1
        }
    }
}

/// One copy as a descriptor names it.
struct Tag {
    home: u64,
    at: u32,
    escaped: bool,
    stored: u32,
}

/// A transaction as the log holds it.
struct Transaction {
    sequence: u32,
    tags: Vec<Tag>,
    /// Each block the transaction revokes, once. A revoke block the log maps at many
    /// positions is read at each, and its records name the same blocks every time.
    revokes: HashSet<u64>,
    /// The first fault met in one of its descriptor or revoke blocks. It is the
    /// transaction's, and counts only where the transaction commits.
    fault: Option<ReadError>,
}

impl Transaction {
    fn numbered(sequence: u32) -> Self {
        Self {
            sequence,
            tags: Vec::new(),
            revokes: HashSet::new(),
            fault: None,
        }
    }

    /// Keep `fault` as the transaction's, where it holds none yet.
    fn hold(&mut self, fault: ReadError) {
        self.fault.get_or_insert(fault);
    }
}

/// Decide what recovering the log whose superblock is `superblock` would apply.
///
/// `journal_blocks` is how many blocks the journal file maps, which `s_maxlen` may not exceed.
/// The home blocks the copies name are held to the filesystem's length by
/// [`Replay::hold_to`], since a copy of the superblock in the log can be what gives that length.
///
/// # Errors
///
/// [`ReadError::JournalUnsupported`] for a log this module does not replay;
/// [`ReadError::JournalMalformed`] for one whose fields or records do not describe a log;
/// [`ReadError::ChecksumMismatch`] for a journal superblock, descriptor, or revoke block whose
/// checksum does not hold; and whatever `log` returns for a block it cannot read.
pub(crate) fn plan(
    superblock: &[u8],
    block_size: usize,
    journal_blocks: u64,
    log: &mut impl Log,
) -> Result<Replay, ReadError> {
    let layout = layout(superblock, block_size, journal_blocks)?;
    let start = get_u32_be(superblock, offset::START);
    if start == 0 {
        // An empty log: nothing was committed that has not reached its home.
        return Ok(Replay::default());
    }
    if start < layout.first || start >= layout.max_len {
        return Err(malformed(0, "a log start outside the journal"));
    }
    let sequence = get_u32_be(superblock, offset::SEQUENCE);
    let committed = scan(&layout, start, sequence, block_size, log)?;
    apply(&layout, committed, log)
}

/// Read the journal superblock's description of the log, refusing what is not replayed.
fn layout(superblock: &[u8], block_size: usize, journal_blocks: u64) -> Result<Layout, ReadError> {
    if superblock.len() < journal::SUPERBLOCK_SIZE || get_u32_be(superblock, 0) != JBD2_MAGIC {
        return Err(malformed(0, "a journal superblock without the jbd2 magic"));
    }
    let version = get_u32_be(superblock, 4);
    if version != JBD2_SUPERBLOCK_V1 && version != JBD2_SUPERBLOCK_V2 {
        return Err(malformed(0, "a journal superblock of an unknown version"));
    }
    // The record is held to itself before a word of it decides what this module replays, so a
    // damaged one is damage and not a feature.
    if let Some(fault) = superblock_fault(superblock, block_size, journal_blocks) {
        return Err(fault);
    }
    if version == JBD2_SUPERBLOCK_V1 {
        return Err(unsupported("a version 1 journal superblock"));
    }
    let compat = get_u32_be(superblock, offset::FEATURE_COMPAT);
    let incompat = get_u32_be(superblock, offset::FEATURE_INCOMPAT);
    if compat & COMPAT_CHECKSUM != 0 {
        return Err(unsupported("the version 1 commit checksum"));
    }
    if incompat & INCOMPAT_ASYNC_COMMIT != 0 {
        return Err(unsupported("asynchronous commits"));
    }
    if incompat & INCOMPAT_FAST_COMMIT != 0 {
        return Err(unsupported("fast commits"));
    }
    let checksums = if incompat & INCOMPAT_CSUM_V3 != 0 {
        Checksums::V3
    } else if incompat & INCOMPAT_CSUM_V2 != 0 {
        Checksums::V2
    } else {
        Checksums::None
    };
    let (max_len, first) = span(superblock, block_size, journal_blocks)?;
    // This bounds the walk of the log and says nothing of the journal: a longer one is sound,
    // and the pinned `e2fsck` passes it (observed).
    if max_len > journal::MAX_JOURNAL_BLOCKS {
        return Err(unsupported("a log of more than 10240000 blocks"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&superblock[offset::UUID..offset::UUID + 16]);
    Ok(Layout {
        max_len,
        first,
        checksums,
        wide: incompat & INCOMPAT_64BIT != 0,
        seed: crc32c(!0, &uuid),
    })
}

/// Hold a journal superblock to the checksum it carries over itself.
fn superblock_checksum_holds(superblock: &[u8]) -> Result<(), ReadError> {
    let stored = get_u32_be(superblock, offset::CHECKSUM);
    let computed = journal::superblock_checksum(superblock);
    if stored != computed {
        return Err(ReadError::ChecksumMismatch {
            object: "journal superblock",
            index: 0,
            stored,
            computed,
        });
    }
    Ok(())
}

/// The journal's length and its first log block, as its superblock records them, held to
/// the filesystem's block size, to the `journal_blocks` the journal file maps, and to the least
/// a log is.
///
/// Observed, at rest and with a log to recover: a Linux 7.1 kernel refuses to mount a
/// filesystem whose journal is shorter than 1024 blocks, its fast-commit area aside, whose first
/// log block is zero or past the journal's end, or whose first log block leaves fewer than 1023
/// blocks after it. The pinned `e2fsck` holds the first of these to a journal with a fast-commit
/// area and passes the others.
fn span(
    superblock: &[u8],
    block_size: usize,
    journal_blocks: u64,
) -> Result<(u32, u32), ReadError> {
    if usize::try_from(get_u32_be(superblock, offset::BLOCK_SIZE)).ok() != Some(block_size) {
        return Err(malformed(
            0,
            "a journal block size other than the filesystem's",
        ));
    }
    let max_len = get_u32_be(superblock, offset::MAX_LEN);
    let first = get_u32_be(superblock, offset::FIRST);
    if u64::from(max_len) > journal_blocks {
        return Err(malformed(0, "a journal longer than the file holding it"));
    }
    if max_len < MIN_JOURNAL_BLOCKS {
        return Err(malformed(0, "a journal of fewer than 1024 blocks"));
    }
    if max_len.saturating_sub(fast_commit_blocks(superblock)) < MIN_JOURNAL_BLOCKS {
        return Err(malformed(
            0,
            "a fast-commit area that leaves the log fewer than 1024 blocks",
        ));
    }
    if first == 0 || first >= max_len {
        return Err(malformed(0, "a first log block outside the journal"));
    }
    if max_len - first < MIN_JOURNAL_BLOCKS - 1 {
        return Err(malformed(
            0,
            "a first log block that leaves the log fewer than 1023 blocks",
        ));
    }
    Ok((max_len, first))
}

/// How many blocks at the journal's end are kept for fast commits, as its superblock records.
fn fast_commit_blocks(superblock: &[u8]) -> u32 {
    // The first version of the record has no feature words to say there is an area.
    if journal::is_version_1(superblock)
        || get_u32_be(superblock, offset::FEATURE_INCOMPAT) & INCOMPAT_FAST_COMMIT == 0
    {
        return 0;
    }
    match get_u32_be(superblock, offset::FAST_COMMIT_BLOCKS) {
        0 => DEFAULT_FAST_COMMIT_BLOCKS,
        blocks => blocks,
    }
}

/// What is wrong with the superblock of a journal, where something is: a checksum over itself
/// that does not hold, feature words that contradict each other or name a feature the format
/// does not define, a block size other than the filesystem's, a length or first block outside
/// the journal file, or a log shorter than the least one is.
///
/// These are the faults of the record itself, which a journal has whether or not it holds
/// anything to recover. What a recovery refuses for a reason of its own, a defined feature it
/// does not replay, is no fault of the journal and is not asked here.
pub(crate) fn superblock_fault(
    superblock: &[u8],
    block_size: usize,
    journal_blocks: u64,
) -> Option<ReadError> {
    if superblock.len() < journal::SUPERBLOCK_SIZE || get_u32_be(superblock, 0) != JBD2_MAGIC {
        return None;
    }
    // The first version of the record ends before the feature words, and shares every field the
    // geometry is read from.
    match get_u32_be(superblock, 4) {
        JBD2_SUPERBLOCK_V2 => {
            if let Err(fault) = features_hold(superblock) {
                return Some(fault);
            }
        }
        JBD2_SUPERBLOCK_V1 => {}
        _ => return None,
    }
    span(superblock, block_size, journal_blocks).err()
}

/// Hold the feature words of a journal superblock to the format, and the record to the checksum
/// they say it carries.
///
/// Observed, each over a journal at rest: the pinned `e2fsck` calls the record corrupt where its
/// checksum does not hold, and also where the checksum is sound and the record names both
/// checksum versions, either beside the version 1 commit checksum, or a checksum type other than
/// crc32c. It names a flag of the incompatible or read-only-compatible word it does not know,
/// and passes one of the compatible word.
fn features_hold(superblock: &[u8]) -> Result<(), ReadError> {
    let compat = get_u32_be(superblock, offset::FEATURE_COMPAT);
    let incompat = get_u32_be(superblock, offset::FEATURE_INCOMPAT);
    let checksums = incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3);
    if checksums != 0 {
        if superblock[offset::CHECKSUM_TYPE] != CRC32C_CHKSUM {
            return Err(malformed(0, "a journal checksum type other than crc32c"));
        }
        superblock_checksum_holds(superblock)?;
        if checksums == INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3 {
            return Err(malformed(0, "both journal checksum versions at once"));
        }
        if compat & COMPAT_CHECKSUM != 0 {
            return Err(malformed(
                0,
                "the version 1 commit checksum beside a later one",
            ));
        }
    }
    let defined = INCOMPAT_REVOKE
        | INCOMPAT_64BIT
        | INCOMPAT_ASYNC_COMMIT
        | INCOMPAT_CSUM_V2
        | INCOMPAT_CSUM_V3
        | INCOMPAT_FAST_COMMIT;
    if incompat & !defined != 0 {
        return Err(malformed(
            0,
            "an incompatible journal feature the format does not define",
        ));
    }
    if get_u32_be(superblock, offset::FEATURE_RO_COMPAT) != 0 {
        return Err(malformed(
            0,
            "a read-only-compatible journal feature the format does not define",
        ));
    }
    Ok(())
}

/// Walk the log from `start`, and return the transactions a sound commit record closes, in
/// log order.
///
/// A descriptor or revoke block that does not hold is a fault of its transaction, raised
/// where the walk reaches that transaction's sound commit record and dropped with the
/// transaction where it reaches none. A log torn while its last transaction was being
/// written ends in blocks of that transaction with no commit after them, and what they hold
/// decides nothing: the transactions committed before it are recovered. Observed: the pinned
/// `e2fsck` and `debugfs journal_run` both recover the earlier transactions of a log whose
/// last, uncommitted one holds a damaged descriptor or revoke block.
fn scan(
    layout: &Layout,
    start: u32,
    sequence: u32,
    block_size: usize,
    log: &mut impl Log,
) -> Result<Vec<Transaction>, ReadError> {
    // A sound log is shorter than the journal: it would otherwise have overwritten its own
    // start. So a walk past that many blocks is in records that never commit, whether a log
    // whose every block claims the sequence it is expected to or a torn descriptor naming more
    // copies than were written, and it ends there as it does at a block of another sequence.
    let span = layout.max_len - layout.first;
    let mut visited = 0u32;

    let mut committed = Vec::new();
    let mut current = Transaction::numbered(sequence);
    let mut at = start;
    'log: loop {
        visited += 1;
        if visited > span {
            break;
        }
        let block = log.read_record(at)?;
        if block.len() != block_size
            || get_u32_be(&block, 0) != JBD2_MAGIC
            || get_u32_be(&block, 8) != current.sequence
        {
            break;
        }
        match get_u32_be(&block, 4) {
            BLOCKTYPE_DESCRIPTOR => {
                if let Err(fault) = check_tail(layout, &block, "journal descriptor", at) {
                    current.hold(fault);
                }
                // The tags are followed as they read, sound or not, since they are what
                // says where the transaction's next record is.
                let (named, fault) = tags(layout, &block, at);
                if let Some(fault) = fault {
                    current.hold(fault);
                }
                for (home, escaped, stored) in named {
                    at = layout.next(at);
                    visited += 1;
                    if visited > span {
                        break 'log;
                    }
                    current.tags.push(Tag {
                        home,
                        at,
                        escaped,
                        stored,
                    });
                }
            }
            BLOCKTYPE_REVOKE => {
                if let Err(fault) = check_tail(layout, &block, "journal revoke block", at) {
                    current.hold(fault);
                }
                match revokes(layout, &block, at) {
                    Ok(revoked) => current.revokes.extend(revoked),
                    Err(fault) => current.hold(fault),
                }
            }
            BLOCKTYPE_COMMIT => {
                if !commit_holds(layout, &block) {
                    break;
                }
                // The transaction commits, so what its records hold is what a recovery
                // applies, and a fault in one of them stops the recovery.
                if let Some(fault) = current.fault.take() {
                    return Err(fault);
                }
                let next = current.sequence.wrapping_add(1);
                committed.push(std::mem::replace(&mut current, Transaction::numbered(next)));
            }
            // A block of no type the log uses ends it, as one with the wrong sequence does.
            _ => break,
        }
        at = layout.next(at);
    }
    Ok(committed)
}

/// Decide which copy each home block takes, from the committed transactions in log order.
fn apply(
    layout: &Layout,
    committed: Vec<Transaction>,
    log: &mut impl Log,
) -> Result<Replay, ReadError> {
    // The last transaction revoking each block. A transaction's position in the log orders
    // it, so the comparison below needs no arithmetic on sequence numbers, which wrap.
    let mut revoked: HashMap<u64, usize> = HashMap::new();
    for (index, transaction) in committed.iter().enumerate() {
        for &home in &transaction.revokes {
            revoked.insert(home, index);
        }
    }

    let mut replay = Replay {
        transactions: u32::try_from(committed.len()).unwrap_or(u32::MAX),
        ..Replay::default()
    };
    for (index, transaction) in committed.iter().enumerate() {
        for tag in &transaction.tags {
            if revoked.get(&tag.home).is_some_and(|&by| by >= index) {
                continue;
            }
            if replay.highest.is_none_or(|(home, _)| tag.home > home) {
                replay.highest = Some((tag.home, tag.at));
            }
            if layout.checksums != Checksums::None {
                let bytes = log.read(tag.at)?;
                let computed = tag_checksum(layout, transaction.sequence, &bytes);
                if computed != tag.stored {
                    replay.skipped.push(Skipped {
                        home: tag.home,
                        sequence: transaction.sequence,
                        stored: tag.stored,
                        computed,
                    });
                    continue;
                }
            }
            let at = log.locate(tag.at)?;
            replay.copies.insert(
                tag.home,
                Copy {
                    at,
                    escaped: tag.escaped,
                },
            );
        }
    }
    Ok(replay)
}

/// The tags of a descriptor block: each copy's home block, whether it was escaped, and the
/// checksum its tag records — the low sixteen bits under `csum_v2`. Beside them, what the
/// block holds that this module does not replay: a tag marking a deleted block, or no tag at
/// all. The tags are answered either way, so a walk can go on to the transaction's next
/// record and learn whether it commits.
fn tags(layout: &Layout, block: &[u8], at: u32) -> (Vec<(u64, bool, u32)>, Option<ReadError>) {
    let size = layout.tag_size();
    let end = layout.body_end(block.len());
    let mut out = Vec::new();
    let mut fault = None;
    let mut pos = HEADER;
    while pos + size <= end {
        let low = u64::from(get_u32_be(block, pos));
        let (flags, high, stored) = match layout.checksums {
            Checksums::V3 => (
                get_u32_be(block, pos + 4),
                get_u32_be(block, pos + 8),
                get_u32_be(block, pos + 12),
            ),
            Checksums::V2 | Checksums::None => {
                let word = get_u32_be(block, pos + 4);
                let high = if layout.wide {
                    get_u32_be(block, pos + 8)
                } else {
                    0
                };
                (word & 0xffff, high, word >> 16)
            }
        };
        if flags & TAG_DELETED != 0 && fault.is_none() {
            fault = Some(unsupported("a tag marking a deleted block"));
        }
        let high = if layout.wide { u64::from(high) } else { 0 };
        out.push(((high << 32) | low, flags & TAG_ESCAPED != 0, stored));
        pos += size;
        if flags & TAG_SAME_UUID == 0 {
            pos += TAG_UUID;
        }
        if flags & TAG_LAST != 0 {
            return (out, fault);
        }
    }
    if out.is_empty() && fault.is_none() {
        fault = Some(malformed(at, "a descriptor block with no tag"));
    }
    (out, fault)
}

/// The blocks a revoke block names.
fn revokes(layout: &Layout, block: &[u8], at: u32) -> Result<Vec<u64>, ReadError> {
    let record = if layout.wide { 8 } else { 4 };
    let count = usize::try_from(get_u32_be(block, REVOKE_COUNT)).unwrap_or(usize::MAX);
    if count < REVOKE_RECORDS
        || count > layout.body_end(block.len())
        || !(count - REVOKE_RECORDS).is_multiple_of(record)
    {
        return Err(malformed(
            at,
            "a revoke block whose count runs past its records",
        ));
    }
    Ok((REVOKE_RECORDS..count)
        .step_by(record)
        .map(|pos| {
            if layout.wide {
                get_u64_be(block, pos)
            } else {
                u64::from(get_u32_be(block, pos))
            }
        })
        .collect())
}

/// Refuse a descriptor or revoke block whose checksum tail does not hold. Such a block in a
/// transaction that commits ends recovery before anything is applied.
fn check_tail(
    layout: &Layout,
    block: &[u8],
    object: &'static str,
    at: u32,
) -> Result<(), ReadError> {
    if layout.checksums == Checksums::None {
        return Ok(());
    }
    let tail = block.len() - TAIL;
    let stored = get_u32_be(block, tail);
    let computed = crc32c(crc32c(layout.seed, &block[..tail]), &[0u8; TAIL]);
    if stored != computed {
        return Err(ReadError::ChecksumMismatch {
            object,
            index: u64::from(at),
            stored,
            computed,
        });
    }
    Ok(())
}

/// Whether a commit block's checksum holds, where the log carries one.
fn commit_holds(layout: &Layout, block: &[u8]) -> bool {
    if layout.checksums == Checksums::None {
        return true;
    }
    let stored = get_u32_be(block, COMMIT_CHECKSUM);
    let c = crc32c(layout.seed, &block[..COMMIT_CHECKSUM]);
    let c = crc32c(c, &[0u8; 4]);
    crc32c(c, &block[COMMIT_CHECKSUM + 4..]) == stored
}

/// The checksum a data block's tag records: over the transaction's sequence number, big-endian,
/// then the block as it was logged. `csum_v2` keeps the low sixteen bits.
fn tag_checksum(layout: &Layout, sequence: u32, bytes: &[u8]) -> u32 {
    let c = crc32c(crc32c(layout.seed, &sequence.to_be_bytes()), bytes);
    match layout.checksums {
        Checksums::V2 => c & 0xffff,
        Checksums::V3 | Checksums::None => c,
    }
}

fn malformed(log_block: u32, detail: &'static str) -> ReadError {
    ReadError::JournalMalformed { log_block, detail }
}

fn unsupported(feature: &'static str) -> ReadError {
    ReadError::JournalUnsupported { feature }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::put_u32_be;

    const BS: usize = 1024;

    /// The least a journal is, which is what each of these is.
    const LEN: u32 = journal::MIN_JOURNAL_BLOCKS;

    /// A change made to a journal superblock before it is planned.
    type Edit = fn(&mut Vec<u8>);

    /// A journal held in memory, one block per entry, its blocks placed at block 1000 on.
    struct Memory(Vec<Vec<u8>>);

    impl Log for Memory {
        fn locate(&mut self, n: u32) -> Result<u64, ReadError> {
            Ok(1000 + u64::from(n))
        }
        fn read(&mut self, n: u32) -> Result<Vec<u8>, ReadError> {
            self.0
                .get(n as usize)
                .cloned()
                .ok_or(ReadError::OutOfRange {
                    what: "block",
                    index: u64::from(n),
                })
        }
    }

    /// A journal of [`LEN`] blocks with no checksums and a log starting at block 1, expecting
    /// transaction 7.
    fn journal() -> Memory {
        journal_of(BS)
    }

    /// [`journal`], in blocks of `bs` bytes.
    fn journal_of(bs: usize) -> Memory {
        let mut sb = vec![0u8; bs];
        put_u32_be(&mut sb, 0, JBD2_MAGIC);
        put_u32_be(&mut sb, 4, JBD2_SUPERBLOCK_V2);
        put_u32_be(&mut sb, offset::BLOCK_SIZE, bs as u32);
        put_u32_be(&mut sb, offset::MAX_LEN, LEN);
        put_u32_be(&mut sb, offset::FIRST, 1);
        put_u32_be(&mut sb, offset::SEQUENCE, 7);
        put_u32_be(&mut sb, offset::START, 1);
        let mut blocks = vec![sb];
        blocks.resize(LEN as usize, vec![0u8; bs]);
        Memory(blocks)
    }

    fn header(block: &mut [u8], kind: u32, sequence: u32) {
        put_u32_be(block, 0, JBD2_MAGIC);
        put_u32_be(block, 4, kind);
        put_u32_be(block, 8, sequence);
    }

    /// One transaction at log block `at`: a descriptor naming `homes` (32-bit tags, the first
    /// with a UUID after it), their data, and a commit.
    fn transaction(j: &mut Memory, at: usize, sequence: u32, homes: &[u32]) -> usize {
        let bs = j.0[0].len();
        let mut d = vec![0u8; bs];
        header(&mut d, BLOCKTYPE_DESCRIPTOR, sequence);
        let mut pos = HEADER;
        for (i, &home) in homes.iter().enumerate() {
            put_u32_be(&mut d, pos, home);
            let mut flags = if i == 0 { 0 } else { TAG_SAME_UUID };
            if i + 1 == homes.len() {
                flags |= TAG_LAST;
            }
            put_u32_be(&mut d, pos + 4, flags);
            pos += 8 + if i == 0 { TAG_UUID } else { 0 };
        }
        j.0[at] = d;
        for (i, &home) in homes.iter().enumerate() {
            j.0[at + 1 + i] = vec![home as u8; bs];
        }
        let commit = at + 1 + homes.len();
        header(&mut j.0[commit], BLOCKTYPE_COMMIT, sequence);
        commit + 1
    }

    fn plan_of(j: &mut Memory) -> Result<Replay, ReadError> {
        let sb = j.0[0].clone();
        let len = j.0.len() as u64;
        plan(&sb, sb.len(), len, j)
    }

    #[test]
    fn a_hand_built_log_replays_in_order() {
        let mut j = journal();
        let next = transaction(&mut j, 1, 7, &[500, 501]);
        transaction(&mut j, next, 8, &[501]);
        let replay = plan_of(&mut j).expect("plan");
        assert_eq!(replay.transactions, 2);
        assert_eq!(
            replay.copies[&500].at, 1002,
            "the first transaction's first data block"
        );
        assert_eq!(
            replay.copies[&501].at, 1006,
            "the second transaction's copy is the last"
        );
    }

    #[test]
    fn a_descriptors_tags_are_as_far_apart_as_its_checksums_make_them() {
        // A descriptor block of four tags in each form, laid out as the pinned debugfs lays one
        // out (observed): the blocks logged are 2000 to 2003, a UUID of zeros follows the first
        // tag, and the last carries the last-tag flag. Under `csum_v2` a tag is two bytes
        // longer than the fields it holds.
        let forms: [(Checksums, bool, usize, &[u16]); 6] = [
            (Checksums::V2, true, 14, &[0xe6b1, 0, 0, 0, 0]),
            (Checksums::V2, false, 10, &[0x90d1, 0, 0]),
            (Checksums::V3, true, 16, &[0, 0, 0, 0, 0xbead, 0xe6b1]),
            (Checksums::V3, false, 16, &[0, 0, 0, 0, 0xbead, 0x90d1]),
            (Checksums::None, true, 12, &[0, 0, 0, 0]),
            (Checksums::None, false, 8, &[0, 0]),
        ];
        for (checksums, wide, size, rest) in forms {
            let layout = Layout {
                max_len: LEN,
                first: 1,
                checksums,
                wide,
                seed: 0,
            };
            assert_eq!(layout.tag_size(), size, "{checksums:?}, {wide}");
            let mut block = vec![0u8; BS];
            let mut pos = HEADER;
            for (i, home) in (2000u32..2004).enumerate() {
                put_u32_be(&mut block, pos, home);
                for (j, word) in rest.iter().enumerate() {
                    block[pos + 4 + 2 * j..pos + 6 + 2 * j].copy_from_slice(&word.to_be_bytes());
                }
                // The flags: the second half of the word after the block, or the whole of it.
                let flags = match i {
                    0 => 0,
                    3 => TAG_SAME_UUID | TAG_LAST,
                    _ => TAG_SAME_UUID,
                };
                block[pos + 6..pos + 8].copy_from_slice(&(flags as u16).to_be_bytes());
                pos += size + if i == 0 { TAG_UUID } else { 0 };
            }
            // What follows the last tag is no tag, whatever it holds.
            block[pos..].fill(0x55);
            let stored = match checksums {
                Checksums::V2 => u32::from(rest[0]),
                Checksums::V3 => 0xbead_0000 | u32::from(rest[5]),
                Checksums::None => 0,
            };
            let want: Vec<_> = (2000..2004).map(|home| (home, false, stored)).collect();
            let (named, fault) = tags(&layout, &block, 1);
            assert!(fault.is_none(), "{checksums:?}, {wide}: {fault:?}");
            assert_eq!(named, want, "{checksums:?}, {wide}");
        }
    }

    #[test]
    fn an_empty_log_replays_nothing() {
        let mut j = journal();
        put_u32_be(&mut j.0[0], offset::START, 0);
        transaction(&mut j, 1, 7, &[500]);
        assert!(plan_of(&mut j).expect("plan").copies.is_empty());
    }

    #[test]
    fn what_this_module_does_not_replay_is_refused_by_name() {
        // Each is a log whose replay this module does not compute.
        let cases: [(&str, Edit); 4] = [
            ("the version 1 commit checksum", |sb| {
                put_u32_be(sb, offset::FEATURE_COMPAT, COMPAT_CHECKSUM)
            }),
            ("asynchronous commits", |sb| {
                put_u32_be(sb, offset::FEATURE_INCOMPAT, INCOMPAT_ASYNC_COMMIT)
            }),
            ("fast commits", |sb| {
                put_u32_be(sb, offset::FEATURE_INCOMPAT, INCOMPAT_FAST_COMMIT);
                put_u32_be(sb, offset::MAX_LEN, LEN + DEFAULT_FAST_COMMIT_BLOCKS);
            }),
            ("a version 1 journal superblock", |sb| {
                put_u32_be(sb, 4, JBD2_SUPERBLOCK_V1)
            }),
        ];
        for (expected, set) in cases {
            let mut j = journal();
            transaction(&mut j, 1, 7, &[500]);
            set(&mut j.0[0]);
            let held = get_u32_be(&j.0[0], offset::MAX_LEN);
            j.0.resize(held as usize, vec![0u8; BS]);
            // The record is sound: what is refused is the replay.
            assert_eq!(
                superblock_fault(&j.0[0], BS, u64::from(held)),
                None,
                "{expected}"
            );
            match plan_of(&mut j) {
                Err(ReadError::JournalUnsupported { feature }) => assert_eq!(feature, expected),
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[test]
    fn feature_words_that_do_not_hold_are_the_records_own_fault() {
        // Each record carries the checksum its features ask for, so the words are what is wrong
        // with it. The compatible word is the one a flag nobody defines is passed in.
        let cases: [(Option<&str>, u32, u32, u32, u8); 8] = [
            (None, 0x8000_0000, 0, 0, 0),
            (None, 0, INCOMPAT_CSUM_V3, 0, CRC32C_CHKSUM),
            (
                Some("an incompatible journal feature the format does not define"),
                0,
                0x40,
                0,
                0,
            ),
            (
                Some("an incompatible journal feature the format does not define"),
                0,
                0x8000_0000 | INCOMPAT_CSUM_V3,
                0,
                CRC32C_CHKSUM,
            ),
            (
                Some("a read-only-compatible journal feature the format does not define"),
                0,
                0,
                1,
                0,
            ),
            (
                Some("both journal checksum versions at once"),
                0,
                INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3,
                0,
                CRC32C_CHKSUM,
            ),
            (
                Some("the version 1 commit checksum beside a later one"),
                COMPAT_CHECKSUM,
                INCOMPAT_CSUM_V2,
                0,
                CRC32C_CHKSUM,
            ),
            (
                Some("a journal checksum type other than crc32c"),
                0,
                INCOMPAT_CSUM_V3,
                0,
                1,
            ),
        ];
        for (expected, compat, incompat, ro_compat, kind) in cases {
            let mut j = journal();
            let sb = &mut j.0[0];
            put_u32_be(sb, offset::FEATURE_COMPAT, compat);
            put_u32_be(sb, offset::FEATURE_INCOMPAT, incompat);
            put_u32_be(sb, offset::FEATURE_RO_COMPAT, ro_compat);
            sb[offset::CHECKSUM_TYPE] = kind;
            let sealed = journal::superblock_checksum(sb);
            put_u32_be(sb, offset::CHECKSUM, sealed);
            let fault = expected.map(|detail| malformed(0, detail));
            assert_eq!(
                superblock_fault(&j.0[0], BS, u64::from(LEN)),
                fault,
                "{expected:?}"
            );
            // A recovery refuses it for the same reason.
            assert_eq!(plan_of(&mut j).err(), fault, "{expected:?}");
        }
    }

    #[test]
    fn a_damaged_feature_word_is_a_checksum_that_does_not_hold() {
        // A flipped bit makes the word name a feature this module does not replay. The record's
        // own checksum says it is damage.
        for (at, bit) in [
            (offset::FEATURE_COMPAT + 3, 0x01),
            (offset::FEATURE_INCOMPAT + 3, 0x04),
            (offset::FEATURE_INCOMPAT + 3, 0x20),
            (offset::FEATURE_RO_COMPAT + 3, 0x01),
        ] {
            let mut j = journal();
            let sb = &mut j.0[0];
            put_u32_be(sb, offset::FEATURE_INCOMPAT, INCOMPAT_CSUM_V3);
            sb[offset::CHECKSUM_TYPE] = CRC32C_CHKSUM;
            let sealed = journal::superblock_checksum(sb);
            put_u32_be(sb, offset::CHECKSUM, sealed);
            sb[at] ^= bit;
            assert!(
                matches!(
                    plan_of(&mut j),
                    Err(ReadError::ChecksumMismatch {
                        object: "journal superblock",
                        ..
                    })
                ),
                "{at:#x}, {bit:#x}"
            );
        }
    }

    #[test]
    fn a_log_past_the_longest_walked_is_refused_by_name_and_sound_at_rest() {
        // The file holds every block the record claims, so the record is right; what a longer
        // log is past is the walk this module bounds.
        let mut j = journal();
        let most = journal::MAX_JOURNAL_BLOCKS;
        for (claimed, refused) in [(most, false), (most + 1, true)] {
            put_u32_be(&mut j.0[0], offset::MAX_LEN, claimed);
            let held = u64::from(claimed);
            let record = j.0[0].clone();
            assert_eq!(superblock_fault(&record, BS, held), None);
            assert!(superblock_fault(&record, BS, held - 1).is_some());
            assert_eq!(
                matches!(
                    plan(&record, BS, held, &mut j),
                    Err(ReadError::JournalUnsupported { .. })
                ),
                refused,
                "{claimed}"
            );
        }
    }

    #[test]
    fn a_deleted_block_tag_is_refused() {
        let mut j = journal();
        transaction(&mut j, 1, 7, &[500]);
        put_u32_be(&mut j.0[1], HEADER + 4, TAG_LAST | TAG_DELETED);
        assert!(matches!(
            plan_of(&mut j),
            Err(ReadError::JournalUnsupported {
                feature: "a tag marking a deleted block"
            })
        ));
    }

    #[test]
    fn a_fault_in_a_transaction_that_does_not_commit_is_discarded_with_it() {
        // Two transactions. Each case writes the second with a fault in one of its records
        // and answers where its commit record is. With the commit, the fault stops the
        // recovery; torn before the commit was written, the second transaction is discarded
        // and what its records hold decides nothing: the first is recovered.
        type Second = fn(&mut Memory, usize) -> usize;
        let faults: [(&str, Second); 2] = [
            ("a tag marking a deleted block", |j, at| {
                let end = transaction(j, at, 8, &[501]);
                put_u32_be(&mut j.0[at], HEADER + 4, TAG_LAST | TAG_DELETED);
                end - 1
            }),
            ("a revoke count past its records", |j, at| {
                header(&mut j.0[at], BLOCKTYPE_REVOKE, 8);
                put_u32_be(&mut j.0[at], REVOKE_COUNT, BS as u32 + 4);
                header(&mut j.0[at + 1], BLOCKTYPE_COMMIT, 8);
                at + 1
            }),
        ];
        for (what, second) in faults {
            let mut j = journal();
            let next = transaction(&mut j, 1, 7, &[500]);
            let commit = second(&mut j, next);
            assert!(plan_of(&mut j).is_err(), "{what}: committed");

            j.0[commit] = vec![0u8; BS];
            let replay = plan_of(&mut j).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(replay.transactions, 1, "{what}");
            assert_eq!(replay.copies.len(), 1, "{what}");
            assert_eq!(replay.copies[&500].at, 1002, "{what}");
        }
    }

    #[test]
    fn geometry_outside_the_journal_is_malformed() {
        let cases: [(&str, Edit); 5] = [
            ("a journal block size other than the filesystem's", |sb| {
                put_u32_be(sb, offset::BLOCK_SIZE, 4096)
            }),
            ("a journal longer than the file holding it", |sb| {
                put_u32_be(sb, offset::MAX_LEN, LEN + 1)
            }),
            ("a first log block outside the journal", |sb| {
                put_u32_be(sb, offset::FIRST, 0)
            }),
            ("a log start outside the journal", |sb| {
                put_u32_be(sb, offset::START, LEN)
            }),
            ("a journal superblock without the jbd2 magic", |sb| {
                put_u32_be(sb, 0, 0)
            }),
        ];
        for (expected, set) in cases {
            let mut j = journal();
            transaction(&mut j, 1, 7, &[500]);
            set(&mut j.0[0]);
            match plan_of(&mut j) {
                Err(ReadError::JournalMalformed { detail, .. }) => assert_eq!(detail, expected),
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_log_that_never_ends_is_followed_for_its_journals_length_and_commits_nothing() {
        // Every block of the log is a revoke block of the expected sequence, so the walk meets
        // no end of its own, and the journal's span is what stops it: in a transaction that
        // never commits, which leaves nothing to replay.
        let mut j = journal();
        for at in 1..LEN as usize {
            let mut b = vec![0u8; BS];
            header(&mut b, BLOCKTYPE_REVOKE, 7);
            put_u32_be(&mut b, REVOKE_COUNT, REVOKE_RECORDS as u32);
            j.0[at] = b;
        }
        let replay = plan_of(&mut j).expect("a log of nothing committed");
        assert_eq!((replay.transactions, replay.copies.len()), (0, 0));
    }

    #[test]
    fn a_torn_descriptor_naming_more_than_the_journal_holds_drops_its_transaction_alone() {
        // Three committed transactions, and a fourth that was being written when the log was cut:
        // its descriptor has lost the flag that ends its tags, so it names as many copies as its
        // block has room for. A 32 KiB block has room for more than the shortest journal holds.
        // The three are recovered, as they are behind a shorter log.
        let mut j = journal_of(32768);
        let mut at = 1;
        for sequence in 7..10 {
            let homes: Vec<u32> = (0..17).map(|k| 500 + sequence * 20 + k).collect();
            at = transaction(&mut j, at, sequence, &homes);
        }
        let torn = at;
        transaction(&mut j, torn, 10, &[900]);
        let word = HEADER + 4;
        let flags = get_u32_be(&j.0[torn], word);
        assert_ne!(flags & TAG_LAST, 0, "the fixture's one tag is its last");
        put_u32_be(&mut j.0[torn], word, (flags & !TAG_LAST) | TAG_SAME_UUID);
        let described = layout(&j.0[0], 32768, u64::from(LEN)).expect("the journal's layout");
        let named = tags(&described, &j.0[torn], 0).0.len();
        assert!(named > LEN as usize, "{named} tags");
        j.0[torn + 2].fill(0);

        let replay = plan_of(&mut j).expect("the committed transactions");
        assert_eq!((replay.transactions, replay.copies.len()), (3, 51));
    }

    #[test]
    fn a_log_shorter_than_the_least_one_is_is_malformed() {
        // Each limit from both sides, as a Linux 7.1 kernel mounts a filesystem and refuses one
        // (observed for each): the journal's length, the length its fast-commit area leaves it,
        // and the blocks from its first log block on.
        let short = Some("a journal of fewer than 1024 blocks");
        let area = Some("a fast-commit area that leaves the log fewer than 1024 blocks");
        let late = Some("a first log block that leaves the log fewer than 1023 blocks");
        let outside = Some("a first log block outside the journal");
        let fast = INCOMPAT_FAST_COMMIT;
        // The version, the length, the first log block, the incompatible features and the
        // fast-commit blocks.
        type Record = (u32, u32, u32, u32, u32);
        let cases: [(Record, Option<&str>); 17] = [
            ((4, 1024, 1, 0, 0), None),
            ((4, 1023, 1, 0, 0), short),
            ((4, 2, 1, 0, 0), short),
            ((4, 0, 1, 0, 0), short),
            ((4, 1024, 2, 0, 0), late),
            ((4, 1025, 2, 0, 0), None),
            ((4, 2023, 1000, 0, 0), None),
            ((4, 2022, 1000, 0, 0), late),
            ((4, 1024, 1024, 0, 0), outside),
            ((4, 1280, 1, fast, 0), None),
            ((4, 1279, 1, fast, 0), area),
            ((4, 1025, 1, fast, 1), None),
            ((4, 4096, 1, fast, 3072), None),
            ((4, 4096, 1, fast, 3073), area),
            ((4, 4096, 1, fast, u32::MAX), area),
            // The area is nothing without its feature, and the first version has no features.
            ((4, 1024, 1, 0, 1000), None),
            ((3, 1024, 1, fast, 1000), None),
        ];
        for ((version, length, first, incompat, blocks), expected) in cases {
            let mut j = journal();
            let sb = &mut j.0[0];
            put_u32_be(sb, 4, version);
            put_u32_be(sb, offset::MAX_LEN, length);
            put_u32_be(sb, offset::FIRST, first);
            put_u32_be(sb, offset::FEATURE_INCOMPAT, incompat);
            put_u32_be(sb, offset::FAST_COMMIT_BLOCKS, blocks);
            assert_eq!(
                superblock_fault(&j.0[0], BS, 4096),
                expected.map(|detail| malformed(0, detail)),
                "length {length}, first {first}, features {incompat:#x}, area {blocks}"
            );
        }
    }

    #[test]
    fn a_revoke_block_read_many_times_revokes_each_block_once() {
        // One revoke block the log reaches at every position names the same blocks each time,
        // so the transaction holds each of them once, not once per visit.
        let mut j = journal();
        let mut b = vec![0u8; BS];
        header(&mut b, BLOCKTYPE_REVOKE, 7);
        let records = (BS - REVOKE_RECORDS) / 4;
        put_u32_be(&mut b, REVOKE_COUNT, (REVOKE_RECORDS + records * 4) as u32);
        for k in 0..records {
            put_u32_be(&mut b, REVOKE_RECORDS + k * 4, 2000 + k as u32);
        }
        for at in 1..40 {
            j.0[at] = b.clone();
        }
        header(&mut j.0[40], BLOCKTYPE_COMMIT, 7);
        let sb = j.0[0].clone();
        let layout = layout(&sb, BS, u64::from(LEN)).expect("a layout");
        let committed = scan(&layout, 1, 7, BS, &mut j).expect("a log");
        assert_eq!(committed.len(), 1);
        assert_eq!(committed[0].revokes.len(), records);
    }

    #[test]
    fn a_copy_of_a_block_past_the_filesystem_is_malformed() {
        let mut j = journal();
        transaction(&mut j, 1, 7, &[500]);
        let sb = j.0[0].clone();
        let replay = plan(&sb, BS, u64::from(LEN), &mut j).expect("a plan");
        assert_eq!(replay.hold_to(501), Ok(()));
        assert!(matches!(
            replay.hold_to(500),
            Err(ReadError::JournalMalformed {
                log_block: 2,
                detail: "a copy of a block past the filesystem",
            })
        ));
    }

    #[test]
    fn a_revoke_count_past_its_block_is_malformed() {
        for count in [0u32, 15, BS as u32 + 4, 18] {
            let mut j = journal();
            let mut b = vec![0u8; BS];
            header(&mut b, BLOCKTYPE_REVOKE, 7);
            put_u32_be(&mut b, REVOKE_COUNT, count);
            j.0[1] = b;
            // The transaction commits, so its revoke block is one a recovery reads.
            header(&mut j.0[2], BLOCKTYPE_COMMIT, 7);
            assert!(
                matches!(
                    plan_of(&mut j),
                    Err(ReadError::JournalMalformed {
                        detail: "a revoke block whose count runs past its records",
                        ..
                    })
                ),
                "r_count {count}"
            );
        }
    }
}
