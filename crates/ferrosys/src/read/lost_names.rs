//! The names in directory blocks that no inode leads to.
//!
//! A directory's inode overwritten leaves the directory's blocks where they were, with every
//! name in them, and nothing that says so. Where the files' own inodes went as well, those names
//! are all that is left of them. This module looks through the blocks no inode claims for ones
//! that are a directory's, and gives the names they hold.
//!
//! # Which blocks are looked through
//!
//! Every block of the filesystem but the ones its superblock and descriptors keep for its own
//! structures, and the ones an inode in use whose record holds maps, keeps its map in, or keeps
//! its attributes in. So a filesystem image stored as a file adds none of its names. The
//! journal's blocks are left out even where its inode is lost, by the copy of its map in the
//! superblock: a journal holds directory blocks as they were at one time and another. A block with
//! a byte in one of the ranges the reader was told are bad is left out too, and counted.
//!
//! # What counts as a directory's block
//!
//! One whose records frame to its end, each naming an inode number the filesystem has, by a name
//! a directory can hold, with a type the format defines. Its dot entries are where the format
//! puts them, or it has none. On a filesystem with checksums it ends in the tail that holds one.
//!
//! # Which directory a block is of
//!
//! A directory's first block opens with its own number and its parent's. No other block says
//! whose it is, but where the filesystem has checksums each one's is seeded with the directory's
//! number and generation. The seed cannot be known without the inode, and it can be worked out
//! from the block, since the block holds both the checksum and all it covers. Blocks whose seeds
//! are the same are of one directory, so the first of them names it for the rest, and an inode
//! whose record holds names it where that is the directory's.
//!
//! A directory kept in its inode has no block, so its names are lost with the inode.
//!
//! What this cannot do is say that a block holds what was written to it. Any bytes give some
//! seed, and only a second block, or the inode, gives one to hold it to.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};

use super::unreached::{Slot, is_source};
use super::{
    BG_BLOCK_UNINIT, Location, MappedBlocks, Names, Place, ReadError, Reader, Structures, TreeWalk,
    Whose, anomaly_in_mapping, dir_block_checksum, is_dir, map_category, maps_data,
};
use crate::crc32c::crc32c_seed;
use crate::io::offset_of;
use crate::number_set::NumberSet;
use crate::ondisk::{
    DX_ROOT_COUNT_OFFSET, EXTENT_MAGIC, FileType, Inode, InodeFlags, get_u16, has_dir_tail,
    put_u16, put_u32, rec_len_from_disk,
};

/// A directory's block that no inode in use leads to, which [`LostNames::search`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LostBlock {
    /// The block's number in the filesystem.
    pub block: u64,
    /// The inode number of the directory the block is of, or `None` where nothing says.
    pub directory: Option<u32>,
    /// The inode number of the directory that one was in, or `None` where its first block was not
    /// found. The root's is 2, its own.
    pub parent: Option<u32>,
    /// Whether the group's block bitmap marks the block in use, or `None` where the bitmap does
    /// not read, does not hold to its checksum, or lies in a range the reader was told is bad.
    ///
    /// `Some(false)` is a block the filesystem had given up, as a deleted directory's is and as
    /// one is that an earlier filesystem left.
    pub marked_in_use: Option<bool>,
}

/// A name in a [`LostBlock`], as [`LostNames::names`] gives it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LostName {
    /// The name, which is one component of a path. In an encrypted directory it is ciphertext.
    pub name: Vec<u8>,
    /// The inode number the name led to.
    pub inode: u32,
    /// The type the entry records, or [`FileType::Unknown`] on a filesystem whose entries record
    /// none.
    pub file_type: FileType,
    /// Whether that inode is in use now, by a record that holds and is of the entry's type.
    ///
    /// It may be another file by now: a number is given out again once its file is deleted.
    pub inode_holds: bool,
}

/// The names in an ext filesystem's directory blocks that no inode in use leads to.
///
/// Built by [`Reader::lost_names`], which finds the blocks that inodes do lead to. The rest are
/// read by [`search`](Self::search), and each block that gives has its names from
/// [`names`](Self::names).
///
/// A name here is weaker evidence than one a directory gives. The checksum of its block cannot be
/// checked while the directory's inode is lost, a deleted directory and an earlier filesystem
/// leave the same blocks, and nothing says what the file it led to held.
pub struct LostNames<'r, R> {
    reader: &'r mut Reader<R>,
    /// The blocks that are the filesystem's own or an inode's.
    claimed: Structures,
    /// The inodes in use whose records hold.
    held: NumberSet,
    /// What the checksums of each directory's blocks are seeded with, for the directories whose
    /// inodes hold, and each one's number.
    seeds: HashMap<u32, u32>,
    /// The groups whose block bitmaps say nothing.
    unmarked: NumberSet,
    /// How many blocks the last search left out for a range the reader was told is bad.
    unsearched: u64,
}

/// The blocks inodes claim, gathered a run at a time.
#[derive(Default)]
pub(super) struct Claims {
    runs: Vec<std::ops::Range<u64>>,
    /// How many runs were left when they were last put in order and joined.
    joined: usize,
    /// The blocks the map being walked is kept in.
    pub(super) maps: Vec<u64>,
}

impl Claims {
    /// Claim the `len` blocks from `start`.
    pub(super) fn add(&mut self, start: u64, len: u64) {
        /// How many runs are held before any are joined.
        const LEAST: usize = 4096;
        let end = start.saturating_add(len);
        match self.runs.last_mut() {
            // A classic map names a contiguous file's blocks one at a time, in order.
            Some(last) if last.end == start => last.end = end,
            _ => self.runs.push(start..end),
        }
        if self.runs.len() >= LEAST.max(self.joined.saturating_mul(2)) {
            let runs = std::mem::take(&mut self.runs);
            self.runs = Structures::of(runs).0.runs;
            self.joined = self.runs.len();
        }
    }
}

/// What a block that is a directory's says of itself.
struct Candidate {
    /// For a directory's first block, the numbers its `.` and its `..` name.
    first: Option<(u32, u32)>,
    /// What the block's checksum was seeded with, on a filesystem with checksums.
    seed: Option<u32>,
    /// Whether it holds a name but those two.
    named: bool,
}

/// Where the second record of a directory's first block ends, which is its `..`.
///
/// The root of an index is a first block whose `..` takes in all the rest of it, where any other
/// leaves room for a tail. The bytes a tail would be in do not tell the two apart: a kernel that
/// gives a directory an index leaves the tail the block had where it was (observed, Linux 7.1).
fn dot_dot_ends(block: &[u8]) -> usize {
    /// Where a record keeps its length.
    const REC_LEN: usize = 4;
    let size = block.len();
    let dot = rec_len_from_disk(get_u16(block, REC_LEN), size);
    let dot_dot = block.get(dot..).filter(|rest| rest.len() > REC_LEN + 1);
    dot + dot_dot.map_or(0, |rest| rec_len_from_disk(get_u16(rest, REC_LEN), size))
}

impl<R: Read + Seek> Reader<R> {
    /// The directory blocks that no inode in use leads to, for the names that are left in them
    /// where a directory's inode is lost.
    ///
    /// Reads every inode in use and every map, and no other block until
    /// [`LostNames::search`]. A lenient reader goes past each record that does not hold, and
    /// keeps it in [`passed_deviations`](crate::FsTree::passed_deviations). The blocks of an
    /// inode whose record or map does not read are among the ones searched.
    ///
    /// # Errors
    ///
    /// Under a strict policy, the first deviation met. Under either, [`ReadError::Io`] where the
    /// source fails.
    pub fn lost_names(&mut self) -> Result<LostNames<'_, R>, ReadError> {
        let mut claims = Claims::default();
        let mut unmarked = NumberSet::new();
        let csum = self.checksummer();
        for group in 0..self.groups_in_reach() {
            // The pass over the inodes below names a descriptor that does not read.
            let desc = match self.group_descriptor(group) {
                Ok(desc) => desc,
                Err(e) if is_source(&e) => return Err(e),
                Err(_) => {
                    unmarked.insert(group);
                    continue;
                }
            };
            for run in self.group_structures(group, &desc) {
                claims.add(run.start, run.end.saturating_sub(run.start));
            }
            let held = if self.feature.has_metadata_csum() {
                self.block_bitmap_holds(group, &desc, &csum)
            } else {
                // No checksum, so what is asked of it is that it is there to read.
                self.block(desc.block_bitmap).map(|_| ())
            };
            match held {
                Ok(()) => {}
                Err(e) if is_source(&e) => return Err(e),
                Err(e) => {
                    self.pass(e)?;
                    unmarked.insert(group);
                }
            }
            let listed = self.listed_in_block(desc.block_bitmap, 0, self.block_size as u64);
            if !listed.is_empty() {
                unmarked.insert(group);
            }
        }

        let mut held = NumberSet::new();
        let mut claimants = NumberSet::new();
        self.each_held(&mut |inode, marked| {
            if inode.links_count != 0 {
                held.insert(inode.number);
            } else if marked != Some(true) {
                // A deleted inode, which an ext2 leaves with the map it had.
                return;
            }
            claimants.insert(inode.number);
        })?;
        let mut seeds = HashMap::new();
        let mut followed = HashSet::new();
        for number in claimants.iter() {
            let inode = self.inode(number)?;
            if let (true, Some(seal)) = (is_dir(&inode), self.seal_of(&inode)) {
                seeds.insert(seal.seed, number);
            }
            self.claim_blocks(&inode, &mut claims, &mut followed)?;
        }
        let mut journal = false;
        for number in self.own_inodes() {
            if let Slot::Held(inode) = self.slot(number)? {
                journal |= number == self.sb.journal_inum;
                self.claim_blocks(&inode, &mut claims, &mut followed)?;
            }
        }
        if !journal && let Some(inode) = self.journal_by_its_copy() {
            self.claim_blocks(&inode, &mut claims, &mut followed)?;
        }
        Ok(LostNames {
            reader: self,
            claimed: Structures::of(claims.runs).0,
            held,
            seeds,
            unmarked,
            unsearched: 0,
        })
    }

    /// Give `claims` the blocks `inode` holds: its data's, its map's and its attributes'. The
    /// mapping blocks `followed` holds were followed for another inode, and are not again.
    fn claim_blocks(
        &mut self,
        inode: &Inode,
        claims: &mut Claims,
        followed: &mut HashSet<u64>,
    ) -> Result<(), ReadError> {
        if inode.file_acl != 0 {
            claims.add(inode.file_acl, 1);
        }
        if !maps_data(inode) {
            return Ok(());
        }
        let read = if inode.flags.contains(InodeFlags::EXTENTS) {
            let mut leaves = Vec::new();
            let mut walk = TreeWalk::new(inode, self.seal_of(inode), Some(inode.number), u64::MAX);
            let whole = 0..u64::MAX;
            let read =
                self.walk_extent_node(&inode.block, None, &whole, &whole, &mut walk, &mut leaves);
            for leaf in leaves {
                claims.add(leaf.start, u64::from(leaf.len));
            }
            for &node in &walk.visited {
                claims.add(node, 1);
            }
            claims.maps.extend(walk.visited);
            read
        } else {
            let mut mapped = MappedBlocks {
                structures: &Structures::default(),
                met: None,
                cluster: 1,
                data: 0,
                clusters: 0,
                last: None,
                claims: Some(claims),
            };
            self.scan_block_map(inode, &mut mapped, followed)
        };
        for block in std::mem::take(&mut claims.maps) {
            let met = self.listed_in_block(block, 0, self.block_size as u64);
            self.hold_record(
                "the map of the file's blocks",
                &met,
                map_category(inode),
                Location::at_inode(inode.number),
            )?;
        }
        match read {
            Err(e) if is_source(&e) => Err(e),
            Err(e) => self.pass_as(anomaly_in_mapping(&e, inode.number, map_category(inode)), e),
            Ok(()) => Ok(()),
        }
    }

    /// The journal's inode as far as the superblock keeps a copy of it, which is its map, or
    /// `None` where it keeps none. It has no number, since no checksum can be asked of its map
    /// without the generation the copy leaves out.
    fn journal_by_its_copy(&self) -> Option<Inode> {
        if !self.feature.has_journal() || self.sb.journal_inum == 0 || self.sb.jnl_backup_type != 1
        {
            return None;
        }
        let mut raw = vec![0; Inode::BLOCK_OFFSET + Inode::BLOCK_BYTES];
        raw.resize(raw.len().max(usize::from(self.sb.inode_size)), 0);
        put_u16(&mut raw, 0, 0o100_600);
        for (at, &word) in self.sb.jnl_blocks[..Inode::BLOCK_BYTES / 4]
            .iter()
            .enumerate()
        {
            put_u32(&mut raw, Inode::BLOCK_OFFSET + at * 4, word);
        }
        let mut inode = self.parse_inode(self.sb.journal_inum, &raw).ok()?;
        if get_u16(&inode.block, 0) == EXTENT_MAGIC {
            inode.flags = InodeFlags::EXTENTS;
        }
        inode.number = 0;
        Some(inode)
    }

    /// What `block` says of itself where it is a directory's, by what the module's own
    /// documentation says one is.
    fn as_lost_block(&self, block: &[u8]) -> Option<Candidate> {
        let mut named = false;
        let (mut own, mut parent) = (None, None);
        self.each_lost_entry(block, &mut |entry| match entry.name.as_slice() {
            b"." => own = Some(entry.inode),
            b".." => parent = Some(entry.inode),
            _ => named = true,
        })
        .ok()?;
        let first = own.zip(parent);
        if !self.feature.has_metadata_csum() {
            return Some(Candidate {
                first,
                seed: None,
                named,
            });
        }
        let count_offset = if first.is_some() && dot_dot_ends(block) == block.len() {
            Some(DX_ROOT_COUNT_OFFSET)
        } else if has_dir_tail(block) {
            None
        } else {
            return None;
        };
        let (stored, covered) = dir_block_checksum(block, count_offset).ok()??;
        let unwound = covered
            .iter()
            .rev()
            .fold(stored, |c, part| crc32c_seed(c, part));
        Some(Candidate {
            first,
            seed: Some(unwound),
            named,
        })
    }

    /// Hand `visit` each entry of `block`, or give the first fault a record has. The block is held
    /// to being a directory's first where its first record is named `.`, and to being a later one
    /// where it is not.
    fn each_lost_entry(
        &self,
        block: &[u8],
        visit: &mut dyn FnMut(super::Entry),
    ) -> Result<(), ReadError> {
        /// Where a record keeps its name's length, and its name.
        const NAME_LEN: usize = 6;
        const NAME: usize = 8;
        let opens = block.get(NAME_LEN) == Some(&1) && block.get(NAME) == Some(&b'.');
        let place = Place::of_block(u64::from(!opens), Whose::default());
        self.for_each_entry_in_block(
            block,
            place,
            Names::Plain,
            None,
            &mut |_, fault| Err(fault),
            &mut |entry| {
                visit(entry);
                Ok(std::ops::ControlFlow::Continue(()))
            },
        )
        .map(|_| ())
    }

    /// Whether the block bitmap of the group `block` is in marks it in use, where that is not one
    /// of the groups `unmarked`.
    fn marks_block(&mut self, block: u64, unmarked: &NumberSet) -> Result<Option<bool>, ReadError> {
        let within = block.saturating_sub(u64::from(self.sb.first_data_block));
        let per_group = u64::from(self.sb.blocks_per_group.max(1));
        let Ok(group) = u32::try_from(within / per_group) else {
            return Ok(None);
        };
        if unmarked.contains(group) {
            return Ok(None);
        }
        let desc = self.group_descriptor(group)?;
        // No block of a group whose bitmap is not initialized was given out but the ones its
        // structures are in, and those are claimed.
        if desc.flags & BG_BLOCK_UNINIT != 0 && self.uninit_flags_apply() && !self.is_earlier(group)
        {
            return Ok(Some(false));
        }
        let bit = within % per_group / self.cluster_blocks();
        let at = offset_of(bit / 8, desc.block_bitmap, self.block_size as u64).ok_or(
            ReadError::OutOfRange {
                what: "block",
                index: desc.block_bitmap,
            },
        )?;
        let byte = self.table_bytes(at, 1)?;
        Ok(Some(byte[0] & (1 << (bit % 8)) != 0))
    }
}

impl<R: Read + Seek> LostNames<'_, R> {
    /// Read every block no inode in use leads to, and give the ones that hold names, in the order
    /// they lie in the filesystem.
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] where the source fails.
    pub fn search(&mut self) -> Result<Vec<LostBlock>, ReadError> {
        let mut blocks = Vec::new();
        // What each block's checksum was seeded with, beside it.
        let mut sealed = Vec::new();
        // The directory whose first block had each seed, and the one that was in.
        let mut firsts = HashMap::new();
        self.unsearched = 0;
        let bs = self.reader.block_size;
        let most = self.reader.max_run_blocks() as u64;
        for gap in self.gaps() {
            let mut at = gap.start;
            while at < gap.end {
                let count = (gap.end - at).min(most);
                let start = offset_of(0, at, bs as u64).ok_or(ReadError::OutOfRange {
                    what: "block",
                    index: at,
                })?;
                let run = self.reader.read_at(start, count as usize * bs)?;
                for (block, bytes) in (at..).zip(run.chunks_exact(bs)) {
                    if !self.reader.listed_in_block(block, 0, bs as u64).is_empty() {
                        self.unsearched += 1;
                        continue;
                    }
                    let Some(found) = self.reader.as_lost_block(bytes) else {
                        continue;
                    };
                    if let Some((seed, first)) = found.seed.zip(found.first) {
                        firsts.insert(seed, first);
                    }
                    if !found.named {
                        continue;
                    }
                    let (directory, parent) = found.first.unzip();
                    blocks.push(LostBlock {
                        block,
                        directory,
                        parent,
                        marked_in_use: self.reader.marks_block(block, &self.unmarked)?,
                    });
                    sealed.push(found.seed);
                }
                at += count;
            }
        }
        for (block, seed) in blocks.iter_mut().zip(sealed) {
            let (None, Some(seed)) = (block.directory, seed) else {
                continue;
            };
            (block.directory, block.parent) = match firsts.get(&seed) {
                Some(&(own, parent)) => (Some(own), Some(parent)),
                None => (self.seeds.get(&seed).copied(), None),
            };
        }
        Ok(blocks)
    }

    /// The names in `block`, one that [`search`](Self::search) found, in the order it holds them.
    ///
    /// # Errors
    ///
    /// [`ReadError`] where the block does not read, or is no directory's.
    pub fn names(&mut self, block: &LostBlock) -> Result<Vec<LostName>, ReadError> {
        let bytes = self.reader.block(block.block)?;
        let mut entries = Vec::new();
        self.reader.each_lost_entry(&bytes, &mut |entry| {
            if !crate::path::is_dot_entry(&entry.name) {
                entries.push(entry);
            }
        })?;
        entries
            .into_iter()
            .map(|entry| {
                Ok(LostName {
                    inode_holds: self.reader.leads(&self.held, &entry)?,
                    name: entry.name,
                    inode: entry.inode,
                    file_type: entry.file_type,
                })
            })
            .collect()
    }

    /// The reader the names are of.
    pub fn reader(&mut self) -> &mut Reader<R> {
        self.reader
    }

    /// How many blocks [`search`](Self::search) looks through: the ones no inode in use leads to
    /// and the filesystem does not keep for itself, as far as the source goes.
    #[must_use]
    pub fn unclaimed(&self) -> u64 {
        self.gaps().iter().map(|gap| gap.end - gap.start).sum()
    }

    /// How many of those the last search left out, for a byte in one of the ranges the reader was
    /// told are bad.
    #[must_use]
    pub const fn unsearched(&self) -> u64 {
        self.unsearched
    }

    /// The runs of blocks nothing claims.
    fn gaps(&self) -> Vec<std::ops::Range<u64>> {
        let sb = &self.reader.sb;
        let held = self.reader.source_len() / self.reader.block_size as u64;
        let end = sb.blocks_count.min(held);
        let mut at = u64::from(sb.first_data_block);
        let mut gaps = Vec::new();
        for run in self.claimed.within(at..end) {
            if at < run.start {
                gaps.push(at..run.start);
            }
            at = run.end;
        }
        if at < end {
            gaps.push(at..end);
        }
        gaps
    }
}
