//! The files of an ext filesystem that no path reaches, as a tree of their own.
//!
//! A directory block that was overwritten takes its names with it and leaves the files they
//! named: each inode is where it was, its blocks are its own, and nothing leads to it. The
//! root's inode overwritten takes every name's way in. This module finds the inodes in use that
//! no path from the root reaches, and shows them as a tree.
//!
//! # What counts as in use
//!
//! Where a group's descriptor and inode bitmap hold to their checksums, the bitmap says which
//! inodes are in use. Everywhere else each slot of the group's table is judged by its own
//! record: one that holds to its checksum, or, on a filesystem without checksums, one whose
//! fields are all values an inode in use has.
//!
//! # What counts as a name
//!
//! A name counts where the directory block holding it does: where its checksum holds, or, on a
//! filesystem without checksums, where its records frame to its end and the directory's first
//! block opens with its own `.` and a `..`. A block that does not hold is passed over whole, so
//! a block overwritten with an older directory's names leads to nothing.
//!
//! # What the tree is
//!
//! A directory that no path reaches still names what is in it. So the tree's root holds the
//! inodes in use that nothing names, each under `#` and its number, which is the name the pinned
//! `e2fsck` gives a file it puts in `/lost+found` (observed), and every other file is below one
//! of them, under its own name.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};
use std::rc::Rc;

use super::{
    BG_INODE_UNINIT, Category, DirectoryMap, Entry, Names, PROJECT_QUOTA_OFFSET, Pending, Place,
    Placed, ReadError, Reader, RecordFault, Records, WalkEntry, WalkFail, Whose,
    index_count_offset, inline_dir_regions, inline_parent, is_dir, is_inline, is_symlink,
    maps_data, names_a_file_type, not_found_or,
};
use crate::extent::{ExtentNode, parse_node};
use crate::fidelity::{Property, Synthesis};
use crate::finding::{Family, PassedDeviations};
use crate::model::ROOT_INO;
use crate::number_set::NumberSet;
use crate::ondisk::{GOOD_OLD_FIRST_INODE, Inode, InodeFlags, get_u32};
use crate::part::TreePart;
use crate::policy::MAX_PATH;
use crate::source::Metadata;
use crate::time::Timestamp;
use crate::tree::{Attributes, Child, FsTree, NodeKind, TreeEntry, TreeError, Usage};
use crate::walk::Unjoined;

/// One inode in use that no directory entry leads to, which [`Unreached`] shows in its root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct UnreachedTop {
    /// The inode's number.
    pub inode: u32,
    /// For a directory whose first block holds, the inode its `..` names: the directory it was
    /// in. That one may be reached by a path, and 2 is the root's own number.
    pub parent: Option<u32>,
    /// Whether the group's inode bitmap marks the inode in use, or `None` where the bitmap does
    /// not read or does not hold to its checksum.
    ///
    /// `Some(false)` is a file the bitmap marks free and whose own record says it is in use,
    /// which a filesystem without checksums can hold where the bitmap was overwritten.
    pub marked_in_use: Option<bool>,
}

/// A node of an [`Unreached`] tree: its root, or an inode.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UnreachedNode(Option<Inode>);

impl UnreachedNode {
    /// The inode, or `None` for the tree's root, which is no inode of the filesystem.
    #[must_use]
    pub const fn inode(&self) -> Option<&Inode> {
        self.0.as_ref()
    }

    fn is_dir(&self) -> bool {
        self.0.as_ref().is_none_or(is_dir)
    }
}

/// The files of an ext filesystem that no path from its root reaches, as a tree.
///
/// Built by [`Reader::unreached`]. It is an [`FsTree`], so the sinks and a manifest take it as
/// they take the filesystem itself.
///
/// The root holds one name for each inode in [`tops`](Self::tops), `#` and the inode's number,
/// and below a directory each file has the name the directory gives it. The root itself is
/// this tree's own: its owner, mode and times come from the caller's [`Synthesis`]. Every other
/// node is an inode of the filesystem, read as the filesystem's own tree reads it.
///
/// The filesystem keeps no checksum of a file's content, so nothing here says whether a file's
/// blocks hold what it was written with.
pub struct Unreached<'r, R> {
    reader: &'r mut Reader<R>,
    survey: Survey,
    /// The part of the tree a walk is held to, where one was named.
    part: Option<TreePart>,
}

/// What a filesystem's inodes and directory entries say between them.
struct Survey {
    /// The inodes in use whose records hold.
    held: NumberSet,
    /// The directories among them that a path from the root reaches.
    reached: NumberSet,
    /// The ones the tree's root holds, ascending.
    tops: Vec<UnreachedTop>,
    /// How many inodes may have been in use and have no record that holds.
    unread: u64,
    /// How many inodes are in use and have no link.
    unlinked: u64,
}

/// What an inode-table slot holds.
pub(super) enum Slot {
    /// Zeros: an inode no file was given.
    Empty,
    /// A record that holds.
    Held(Box<Inode>),
    /// Bytes that are no inode in use, and why.
    Broken(ReadError),
}

/// What the blocks of a directory that hold say.
struct Listed {
    /// The inode its `..` names.
    parent: Option<u32>,
    /// Its names, without `.` and `..`, in the order it lists them.
    names: Vec<Entry>,
}

/// Whether `err` is the source failing to be read, which says nothing of the filesystem and
/// stops a read under either policy.
pub(super) fn is_source(err: &ReadError) -> bool {
    err.anomaly().category == Category::Source
}

impl<R: Read + Seek> Reader<R> {
    /// The inodes in use that no path from the root reaches, as a tree.
    ///
    /// Reads every inode in use and every directory once. A lenient reader goes past each
    /// record and each directory block that does not hold, and keeps it in
    /// [`passed_deviations`](FsTree::passed_deviations).
    ///
    /// The inodes the format keeps for itself are not in the tree: the reserved ones, the
    /// journal, the orphan file, the quota files, and an inode holding an attribute's value.
    /// Neither is an inode in use with no link, which is a file deleted while it was open.
    /// [`Unreached::unlinked`] counts those.
    ///
    /// # Errors
    ///
    /// Under a strict policy, the first deviation met, which an inode no path reaches is not by
    /// itself. Under either, [`ReadError::Io`] where the source fails, and
    /// [`ReadError::WalkTooLarge`] where a directory holds more names than the bounds allow.
    pub fn unreached(&mut self) -> Result<Unreached<'_, R>, ReadError> {
        let survey = Survey::of(self)?;
        Ok(Unreached {
            part: None,
            reader: self,
            survey,
        })
    }

    /// What the slot of inode `number` holds.
    pub(super) fn slot(&mut self, number: u32) -> Result<Slot, ReadError> {
        let raw = match self.inode_raw(number) {
            Ok(raw) => raw,
            Err(e) if is_source(&e) => return Err(e),
            Err(e) => return Ok(Slot::Broken(e)),
        };
        if raw.iter().all(|&byte| byte == 0) {
            return Ok(Slot::Empty);
        }
        if let Some(fault) = self.inode_checksum_fault(number, &raw) {
            return Ok(Slot::Broken(fault));
        }
        let inode = match self.parse_inode(number, &raw) {
            Ok(inode) => inode,
            Err(e) => return Ok(Slot::Broken(e)),
        };
        if !names_a_file_type(inode.mode) {
            return Ok(Slot::Broken(ReadError::BadInodeType {
                inode: number,
                file_type: inode.mode & 0o170000,
            }));
        }
        if self.feature.has_metadata_csum() {
            return Ok(Slot::Held(Box::new(inode)));
        }
        // No checksum speaks for the record, so its fields do.
        let fault = self
            .meaningless_field(number, &inode, &raw)
            .or_else(|| self.extra_size_fault(&inode))
            .or_else(|| self.named_blocks_fault(&inode));
        Ok(match fault {
            Some(fault) => Slot::Broken(fault),
            None => Slot::Held(Box::new(inode)),
        })
    }

    /// The first block `inode` itself names, in its map's root or as its attribute block, that
    /// the filesystem does not have, or the fault of a map's root that does not parse.
    fn named_blocks_fault(&self, inode: &Inode) -> Option<ReadError> {
        if let Err(e) = self.check_block(inode.file_acl) {
            return Some(e);
        }
        if !maps_data(inode) {
            return None;
        }
        let named: Vec<u64> = if inode.flags.contains(InodeFlags::EXTENTS) {
            match parse_node(&inode.block) {
                Ok(ExtentNode::Leaves(leaves)) => leaves
                    .iter()
                    .map(|leaf| leaf.start.saturating_add(u64::from(leaf.len).max(1) - 1))
                    .collect(),
                Ok(ExtentNode::Index { entries, .. }) => entries.iter().map(|e| e.leaf).collect(),
                Err(e) => return Some(ReadError::Parse(e)),
            }
        } else {
            (0..Inode::BLOCK_BYTES / 4)
                .map(|i| u64::from(get_u32(&inode.block, i * 4)))
                .collect()
        };
        named
            .into_iter()
            .find_map(|block| self.check_block(block).err())
    }

    /// What the blocks of directory `inode` that hold say, with each that does not, and each
    /// fault met in one that does, held to the policy.
    ///
    /// `spent` is what the directories read so far claim between them, as
    /// [`spend_directory_blocks`](Self::spend_directory_blocks) counts it. A directory that
    /// takes it past the blocks there are is passed over, and so is every one after it: on a
    /// sound filesystem no directory does.
    fn held_names(&mut self, inode: &Inode, spent: &mut u64) -> Result<Listed, ReadError> {
        let mut listed = Listed {
            parent: None,
            names: Vec::new(),
        };
        if is_inline(inode) {
            listed.parent = Some(inline_parent(inode));
            let (regions, fault) = inline_dir_regions(inode);
            if let Some(fault) = fault {
                self.pass_at(fault, inode.number)?;
            }
            for region in regions {
                self.held_records(inode, &region, Place::Later, &mut listed)?;
            }
            return Ok(listed);
        }
        let within = *spent <= self.materialized_block_bound();
        let map = within.then(|| self.directory_map(inode));
        let map = match map {
            Some(map) if self.spend_directory_blocks(spent, map.claimed) => map,
            _ => {
                let shared = ReadError::DirectoryBlocksShared {
                    inode: inode.number,
                };
                self.pass_at(shared, inode.number)?;
                return Ok(listed);
            }
        };
        self.hold_dir_map(&map, inode, None)?;
        let DirectoryMap {
            blocks,
            past,
            fault,
            ..
        } = map;
        match fault {
            Some(e) if is_source(&e) => return Err(e),
            Some(e) => self.pass_at(e, inode.number)?,
            None => {}
        }
        let seal = self.seal_of(inode);
        let indexed = inode.flags.contains(InodeFlags::INDEX);
        let (root_indexed, interior) = match seal {
            None => Default::default(),
            // An index that does not read is a block that does not, which the loop below meets.
            Some(_) => match self.directory_index_layout(&blocks, indexed) {
                Err(e) if is_source(&e) => return Err(e),
                Err(_) => (indexed, Default::default()),
                Ok(layout) => layout,
            },
        };
        let csum = self.checksummer();
        let mut seen = HashSet::new();
        for (logical, phys) in (0..).zip(blocks.into_iter().chain(past)) {
            if phys == 0 || !seen.insert(phys) {
                continue;
            }
            let block = match self.block(phys) {
                Ok(block) => block,
                Err(e) if is_source(&e) => return Err(e),
                Err(e) => {
                    self.pass_at(e, inode.number)?;
                    continue;
                }
            };
            let records = Records {
                number: inode.number,
                path: None,
                block: Some(phys),
            };
            self.hold_dir_records(records, &block)?;
            if let Some(seal) = seal {
                let count_offset = index_count_offset(logical, root_indexed, &interior);
                let held = self.verify_one_dir_block(phys, &block, seal.seed, count_offset, &csum);
                if let Err(fault) = held {
                    self.pass_at(fault, inode.number)?;
                    continue;
                }
            }
            let whose = Whose {
                own: Some(inode.number),
                parent: None,
            };
            self.held_records(inode, &block, Place::of_block(logical, whose), &mut listed)?;
        }
        Ok(listed)
    }

    /// Add to `listed` the records of one run of directory `inode`'s, which sits at `place`,
    /// where the run holds: where it frames to its end and its dot entries are where the format
    /// puts them, or where its checksum has answered for it.
    fn held_records(
        &mut self,
        inode: &Inode,
        run: &[u8],
        place: Place,
        listed: &mut Listed,
    ) -> Result<(), ReadError> {
        let cap = self
            .limits
            .max_walk_entries
            .min(self.max_names())
            .saturating_sub(listed.names.len());
        let sealed = self.feature.has_metadata_csum();
        let mut faults = Vec::new();
        let mut names = Vec::new();
        let mut parent = None;
        let read = self.for_each_entry_in_block(
            run,
            place,
            Names::of(inode),
            None,
            &mut |kind, fault| {
                faults.push((kind, fault));
                Ok(())
            },
            &mut |entry| {
                if entry.name == b".." {
                    parent = Some(entry.inode);
                } else if !crate::path::is_dot_entry(&entry.name) {
                    if names.len() >= cap {
                        return Err(ReadError::WalkTooLarge { limit: cap });
                    }
                    names.push(entry);
                }
                Ok(std::ops::ControlFlow::Continue(()))
            },
        );
        let _ = read?;
        let holds = sealed
            || !faults
                .iter()
                .any(|(kind, _)| matches!(kind, RecordFault::Framing | RecordFault::Dot));
        for (_, fault) in faults {
            self.pass_at(fault, inode.number)?;
        }
        if holds {
            listed.names.append(&mut names);
            listed.parent = listed.parent.or(parent);
        }
        Ok(())
    }
}

impl Survey {
    /// Read every inode in use of `reader`'s filesystem and every directory among them.
    fn of<R: Read + Seek>(reader: &mut Reader<R>) -> Result<Self, ReadError> {
        let mut survey = Self {
            held: NumberSet::new(),
            reached: NumberSet::new(),
            tops: Vec::new(),
            unread: 0,
            unlinked: 0,
        };
        let mut directories = NumberSet::new();
        // The inodes in use by their own records whose bitmap says otherwise, or says nothing.
        let mut marked_free = NumberSet::new();
        let mut unmarked = NumberSet::new();
        survey.unread = reader.each_held(&mut |inode, marked| {
            if inode.flags.contains(InodeFlags::EA_INODE) {
                return;
            }
            if inode.links_count == 0 {
                survey.unlinked += u64::from(marked == Some(true));
                return;
            }
            survey.held.insert(inode.number);
            if is_dir(inode) {
                directories.insert(inode.number);
            }
            match marked {
                Some(true) => {}
                Some(false) => _ = marked_free.insert(inode.number),
                None => _ = unmarked.insert(inode.number),
            }
        })?;

        let marked = |number: u32| {
            if marked_free.contains(number) {
                Some(false)
            } else if unmarked.contains(number) {
                None
            } else {
                Some(true)
            }
        };
        survey.trace(reader, &directories, marked)?;
        Ok(survey)
    }

    /// Follow every name that counts, and find which of the inodes held the tree's root holds.
    fn trace<R: Read + Seek>(
        &mut self,
        reader: &mut Reader<R>,
        directories: &NumberSet,
        marked: impl Fn(u32) -> Option<bool>,
    ) -> Result<(), ReadError> {
        let mut spent = 0;
        // Every inode a name that counts leads to, from a directory a path reaches or from one
        // no path does.
        let mut named = NumberSet::new();
        let mut stack = Vec::new();
        if directories.contains(ROOT_INO) {
            self.reached.insert(ROOT_INO);
            named.insert(ROOT_INO);
            stack.push(ROOT_INO);
        } else {
            let fault = match reader.slot(ROOT_INO)? {
                Slot::Broken(fault) => fault,
                Slot::Held(inode) => ReadError::RootNotADirectory {
                    file_type: inode.mode & 0o170000,
                },
                Slot::Empty => ReadError::RootNotADirectory { file_type: 0 },
            };
            reader.pass_at(fault, ROOT_INO)?;
        }
        while let Some(number) = stack.pop() {
            for entry in self.names_of(reader, number, &mut spent)?.names {
                if reader.leads(&self.held, &entry)? {
                    named.insert(entry.inode);
                    if directories.contains(entry.inode) && self.reached.insert(entry.inode) {
                        stack.push(entry.inode);
                    }
                }
            }
        }

        // Each directory no path reaches, by its number, with the ones it names in turn.
        let mut lost: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut parents: HashMap<u32, u32> = HashMap::new();
        let numbers: Vec<u32> = directories
            .iter()
            .filter(|&number| !self.reached.contains(number))
            .collect();
        for &number in &numbers {
            let listed = self.names_of(reader, number, &mut spent)?;
            if let Some(parent) = listed.parent {
                parents.insert(number, parent);
            }
            let mut below = Vec::new();
            for entry in listed.names {
                if entry.inode != number && reader.leads(&self.held, &entry)? {
                    named.insert(entry.inode);
                    if directories.contains(entry.inode) && !self.reached.contains(entry.inode) {
                        below.push(entry.inode);
                    }
                }
            }
            lost.insert(number, below);
        }

        let mut tops: Vec<u32> = self
            .held
            .iter()
            .filter(|&number| !named.contains(number))
            .collect();
        // Directories that name each other in a ring are each named, and nothing outside leads
        // in, so the lowest-numbered one no top leads to is a top itself.
        let mut led_to = NumberSet::new();
        let follow = |top: u32, led_to: &mut NumberSet| {
            let mut stack = vec![top];
            while let Some(number) = stack.pop() {
                if let Some(below) = lost.get(&number)
                    && led_to.insert(number)
                {
                    stack.extend(below);
                }
            }
        };
        for &top in &tops {
            follow(top, &mut led_to);
        }
        for number in numbers {
            if !led_to.contains(number) {
                follow(number, &mut led_to);
                tops.push(number);
            }
        }
        tops.sort_unstable();
        self.tops = tops
            .into_iter()
            .map(|inode| UnreachedTop {
                inode,
                parent: parents.get(&inode).copied(),
                marked_in_use: marked(inode),
            })
            .collect();
        Ok(())
    }

    /// The names of directory `number`, whose record holds.
    fn names_of<R: Read + Seek>(
        &self,
        reader: &mut Reader<R>,
        number: u32,
        spent: &mut u64,
    ) -> Result<Listed, ReadError> {
        let inode = reader.inode(number)?;
        reader.held_names(&inode, spent)
    }
}

/// What a group's inode bitmap says, and how far it is believed.
enum Marks {
    /// The bitmap and the descriptor hold to their checksums, and these are the inodes in use.
    Vouched(Vec<u32>),
    /// The bitmap reads and nothing answers for it: the inodes it marks, and how many of the
    /// table's slots may have been given out.
    Read { marked: NumberSet, slots: u32 },
    /// The bitmap does not read, or does not hold to its checksum.
    Unknown { slots: u32 },
}

impl Marks {
    /// Whether the bitmap marks inode `number` in use, where it is worth asking.
    fn of(&self, number: u32) -> Option<bool> {
        match self {
            Marks::Vouched(_) => Some(true),
            Marks::Read { marked, .. } => Some(marked.contains(number)),
            Marks::Unknown { .. } => None,
        }
    }
}

impl<R: Read + Seek> Reader<R> {
    /// The groups the source has room for, and two more as a scan allows.
    pub(super) fn groups_in_reach(&self) -> u32 {
        let blocks = self.source_len() / self.block_size as u64;
        let room = blocks / u64::from(self.sb.blocks_per_group.max(1)) + 2;
        u64::from(self.group_count()).min(room) as u32
    }

    /// Read each slot of the inode tables that may hold an inode a path leads to, and hand `held`
    /// every record that holds, with whether the group's bitmap marks it in use. Answers how many
    /// may have been in use and have no record that holds, each of which is kept as a deviation.
    pub(super) fn each_held(
        &mut self,
        held: &mut dyn FnMut(&Inode, Option<bool>),
    ) -> Result<u64, ReadError> {
        let mut unread = 0;
        for group in 0..self.groups_in_reach() {
            let marks = match self.group_marks(group)? {
                Some(marks) => marks,
                None => continue,
            };
            let first = u64::from(group) * u64::from(self.sb.inodes_per_group) + 1;
            let judged: Vec<u32> = match &marks {
                Marks::Vouched(numbers) => numbers.clone(),
                Marks::Read { slots, .. } | Marks::Unknown { slots } => (first
                    ..first + u64::from(*slots))
                    .map_while(|number| u32::try_from(number).ok())
                    .take_while(|&number| number <= self.sb.inodes_count)
                    .collect(),
            };
            for number in judged {
                if !self.is_ordinary(number) {
                    continue;
                }
                let marked = marks.of(number);
                let slot = self.slot(number)?;
                // What the slot of an inode in use holds decides what the tree is made of, and so
                // does one that nothing else says is free.
                if marked != Some(false) || matches!(slot, Slot::Held(_)) {
                    let names = matches!(&slot, Slot::Held(inode) if is_dir(inode));
                    self.hold_inode_record(number, names, None)?;
                }
                match slot {
                    Slot::Held(inode) => held(&inode, marked),
                    Slot::Empty if marked == Some(true) => {
                        unread += 1;
                        let fault = ReadError::BadInodeType {
                            inode: number,
                            file_type: 0,
                        };
                        self.pass_at(fault, number)?;
                    }
                    Slot::Empty => {}
                    // A slot the bitmap marks free holds what was left there. One the bitmap
                    // says nothing of holds bytes that were an inode, or were written over one.
                    Slot::Broken(fault) if marked != Some(false) => {
                        unread += 1;
                        self.pass_at(fault, number)?;
                    }
                    Slot::Broken(_) => {}
                }
            }
        }
        Ok(unread)
    }

    /// The inodes the format keeps for itself, which [`each_held`](Self::each_held) leaves out.
    pub(super) fn own_inodes(&self) -> Vec<u32> {
        let first = self.sb.first_ino.min(GOOD_OLD_FIRST_INODE);
        let mut own: Vec<u32> = (1..first).chain(self.own_past_the_first()).collect();
        own.sort_unstable();
        own.dedup();
        own.retain(|&number| number != 0 && number != ROOT_INO);
        own
    }

    /// The inodes the superblock names as the format's own, or zero for one it does not have.
    fn own_past_the_first(&self) -> [u32; 3] {
        [
            self.sb.journal_inum,
            self.sb.orphan_file_inum,
            get_u32(&self.sb_raw, PROJECT_QUOTA_OFFSET),
        ]
    }

    /// Whether `entry` leads to one of the inodes `held` that is of the type the entry records.
    pub(super) fn leads(&mut self, held: &NumberSet, entry: &Entry) -> Result<bool, ReadError> {
        if !held.contains(entry.inode) {
            return Ok(false);
        }
        let mode = self.inode(entry.inode)?.mode;
        Ok(self
            .entry_type_fault(entry.inode, entry.file_type, mode)
            .is_none())
    }

    /// What the inode bitmap of group `group` says, or `None` for a group none of whose inodes
    /// were given out, or whose table no descriptor places.
    fn group_marks(&mut self, group: u32) -> Result<Option<Marks>, ReadError> {
        let desc = match self.group_descriptor(group) {
            Ok(desc) => desc,
            Err(e) if is_source(&e) => return Err(e),
            Err(e) => return self.pass(e).map(|()| None),
        };
        let bitmap_fault = match self.allocation_holds(group) {
            Ok(()) => None,
            Err(e) if is_source(&e) => return Err(e),
            Err(e) => Some(e),
        };
        // The descriptor's flag and its count of the slots never given out are believed where
        // its own checksum holds, whatever the bitmap's does.
        let raw = self.group_descriptor_raw(group)?;
        let mut slots = self.sb.inodes_per_group;
        if self.uninit_flags_apply()
            && !self.is_earlier(group)
            && self.descriptor_fault(group, &raw, &desc).is_none()
        {
            if desc.flags & BG_INODE_UNINIT != 0 {
                return Ok(None);
            }
            slots = slots.saturating_sub(desc.itable_unused);
        }
        if let Some(fault) = bitmap_fault {
            self.pass(fault)?;
            return Ok(Some(Marks::Unknown { slots }));
        }
        let numbers = match self.group_in_use_inodes(group) {
            Ok(numbers) => numbers,
            Err(e) if is_source(&e) => return Err(e),
            Err(e) => {
                self.pass(e)?;
                return Ok(Some(Marks::Unknown { slots }));
            }
        };
        self.hold_inode_bitmap(group, 0..self.sb.inodes_per_group)?;
        if self.feature.has_metadata_csum() && !self.is_earlier(group) {
            return Ok(Some(Marks::Vouched(numbers)));
        }
        let mut marked = NumberSet::new();
        for number in numbers {
            marked.insert(number);
        }
        Ok(Some(Marks::Read { marked, slots }))
    }

    /// Whether inode `number` is one a path leads to where it is in use: the root, or one past
    /// those the format keeps for itself.
    fn is_ordinary(&self, number: u32) -> bool {
        number == ROOT_INO
            || number >= self.sb.first_ino && !self.own_past_the_first().contains(&number)
    }
}

/// The name the tree's root gives inode `number`.
fn top_name(number: u32) -> Vec<u8> {
    format!("#{number}").into_bytes()
}

impl<R: Read + Seek> Unreached<'_, R> {
    /// The inodes in use that no directory entry leads to, ascending, which the tree's root
    /// holds. Of directories that name each other in a ring, one.
    #[must_use]
    pub fn tops(&self) -> &[UnreachedTop] {
        &self.survey.tops
    }

    /// The top that is inode `number`, where one is.
    #[must_use]
    pub fn top(&self, number: u32) -> Option<&UnreachedTop> {
        let tops = &self.survey.tops;
        let at = tops.binary_search_by_key(&number, |top| top.inode).ok()?;
        Some(&tops[at])
    }

    /// How many inodes are in use and have a record that holds, whether or not a path reaches
    /// them. The root is one where its record holds, so zero says that no file of the filesystem
    /// can be found by its inode.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.survey.held.len()
    }

    /// How many inodes may have been in use and have no record that holds, so that what they
    /// were is not known: those the bitmap marks in use, and, where the bitmap does not hold
    /// either, each slot with bytes that are no inode. Where nothing answers for the bitmap, what
    /// it marks may be what was written over it.
    #[must_use]
    pub const fn unread(&self) -> u64 {
        self.survey.unread
    }

    /// How many inodes are in use and have no link: files deleted while they were open, which
    /// a mount finishes with.
    #[must_use]
    pub const fn unlinked(&self) -> u64 {
        self.survey.unlinked
    }

    /// The node at `path` in this tree, with a symbolic link at its end given as itself. Every
    /// link before that is followed, an absolute one from this tree's root, as
    /// [`find`](FsTree::find) follows the last as well.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] where the path names nothing in the tree,
    /// [`ReadError::NotADirectory`] where it goes through something else, and the variant that
    /// says so where what it passes through does not read.
    pub fn lookup_no_follow(&mut self, path: &[u8]) -> Result<UnreachedNode, ReadError> {
        crate::resolve::drive(self, path, false)
    }

    /// The reader the tree is of.
    pub fn reader(&mut self) -> &mut Reader<R> {
        self.reader
    }

    /// The inode a name leads to, or `None` where it leads to nothing this tree holds and the
    /// policy passes the name over: `number` is what the entry names, `recorded` the type it
    /// records, and `path`, where the read knows it, the entry's own.
    fn follow(
        &mut self,
        pending: Pending,
        path: Option<&[u8]>,
    ) -> Result<Option<Inode>, ReadError> {
        let Pending {
            number, recorded, ..
        } = pending;
        let fault = if !self.survey.held.contains(number) {
            match self.reader.slot(number)? {
                Slot::Broken(fault) => fault,
                _ => ReadError::DirEntryUnusedInode { inode: number },
            }
        } else if self.survey.reached.contains(number) {
            // A path from the root reaches the directory, and its files with it.
            ReadError::RepeatedDirectory { inode: number }
        } else {
            let inode = self.reader.inode(number)?;
            match self.reader.entry_type_fault(number, recorded, inode.mode) {
                Some(fault) => fault,
                None => return Ok(Some(inode)),
            }
        };
        self.reader.pass_named(fault, number, path)?;
        Ok(None)
    }

    /// The names in `node`, a directory, in byte order, the first where one is listed twice.
    fn names_in(
        &mut self,
        node: &UnreachedNode,
        spent: &mut u64,
    ) -> Result<Vec<(Vec<u8>, Pending)>, ReadError> {
        let mut names: Vec<(Vec<u8>, Pending)> = match node.inode() {
            None => self
                .survey
                .tops
                .iter()
                .map(|top| {
                    let pending = Pending {
                        number: top.inode,
                        parent: 0,
                        recorded: crate::ondisk::FileType::Unknown,
                    };
                    (top_name(top.inode), pending)
                })
                .collect(),
            Some(inode) => {
                self.reader.refuse_ciphertext(inode)?;
                let listed = self.reader.held_names(inode, spent)?;
                listed
                    .names
                    .into_iter()
                    .map(|entry| {
                        let pending = Pending {
                            number: entry.inode,
                            parent: inode.number,
                            recorded: entry.file_type,
                        };
                        (entry.name, pending)
                    })
                    .collect()
            }
        };
        names.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(names)
    }

    /// The names in `node`, the directory at `path`, as the walk's frontier takes them.
    fn frontier(
        &mut self,
        node: &UnreachedNode,
        path: &[u8],
    ) -> Result<Vec<Unjoined<Pending>>, ReadError> {
        let mut spent = self.reader.walk_dir_blocks;
        let names = self.names_in(node, &mut spent)?;
        self.reader.walk_dir_blocks = spent;
        let path: Rc<[u8]> = Rc::from(path);
        names
            .into_iter()
            .rev()
            .map(|(name, pending)| {
                Unjoined::below(&path, name, pending)
                    .map_err(|_| ReadError::PathTooLong { limit: MAX_PATH })
            })
            .collect()
    }
}

/// The walk of the filesystem's own tree, over what [`Unreached::frontier`] lists.
impl<R: Read + Seek> crate::walk::Walk for Unreached<'_, R> {
    type Keep = Pending;
    type Entry = Placed;
    type Key = u32;
    type Error = ReadError;

    /// The root's own names are no directory's records, so they are counted beside the names
    /// the filesystem has room for.
    fn cap(&mut self) -> usize {
        let names = self
            .reader
            .max_names()
            .saturating_add(self.survey.tops.len());
        self.reader.limits.max_walk_entries.min(names)
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, ReadError> {
        self.reader.walk_dir_blocks = 0;
        Ok((self.frontier(&UnreachedNode(None), b"")?, Vec::new()))
    }

    fn resolve(&mut self, pending: Unjoined<Pending>) -> Result<Option<Placed>, ReadError> {
        let (path, pending) = pending.into_joined();
        let Some(inode) = self.follow(pending, Some(&path))? else {
            return Ok(None);
        };
        self.reader.hold_file_size(&inode)?;
        Ok(Some(Placed {
            entry: WalkEntry {
                path,
                number: pending.number,
                inode,
            },
            parent: pending.parent,
        }))
    }

    fn descend_key(&self, placed: &Placed) -> Option<u32> {
        is_dir(&placed.entry.inode).then_some(placed.entry.number)
    }

    fn children(&mut self, placed: &Placed) -> Result<Vec<Unjoined<Pending>>, ReadError> {
        let entry = &placed.entry;
        self.frontier(&UnreachedNode(Some(entry.inode.clone())), &entry.path)
    }

    fn repeated(&mut self, placed: &Placed) -> Result<(), ReadError> {
        self.reader.repeated(placed)
    }

    fn repeated_name(&mut self, pending: &Unjoined<Pending>) -> Result<(), ReadError> {
        self.reader.repeated_name(pending)
    }

    fn too_large(limit: usize) -> ReadError {
        ReadError::WalkTooLarge { limit }
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        self.reader.account()
    }
}

/// A path in the tree resolves as one in the filesystem does, through the symbolic links on
/// the way, with this tree's root as the root an absolute link starts from.
impl<R: Read + Seek> crate::resolve::Resolve for Unreached<'_, R> {
    /// An inode number, or zero for the root.
    type Ancestor = u32;
    type Node = UnreachedNode;
    type Error = ReadError;

    fn root_node(&mut self) -> Result<UnreachedNode, ReadError> {
        Ok(UnreachedNode(None))
    }

    fn ancestor_of(&self, node: &UnreachedNode) -> u32 {
        node.inode().map_or(0, |inode| inode.number)
    }

    fn node_at(&mut self, ancestor: u32) -> Result<UnreachedNode, ReadError> {
        Ok(UnreachedNode(if ancestor == 0 {
            None
        } else {
            Some(self.reader.inode(ancestor)?)
        }))
    }

    fn is_directory(&self, node: &UnreachedNode) -> bool {
        node.is_dir()
    }

    fn find_name(
        &mut self,
        dir: &UnreachedNode,
        name: &[u8],
    ) -> Result<Option<UnreachedNode>, ReadError> {
        let names = self.names_in(dir, &mut 0)?;
        let at = names.partition_point(|(listed, _)| listed.as_slice() < name);
        let Some((_, pending)) = names.get(at).filter(|(listed, _)| listed == name) else {
            return Ok(None);
        };
        let inode = self.follow(*pending, None)?;
        Ok(inode.map(|inode| UnreachedNode(Some(inode))))
    }

    fn read_link(
        &mut self,
        node: &UnreachedNode,
        path: &[u8],
    ) -> Result<Option<Vec<u8>>, ReadError> {
        match node.inode() {
            Some(inode) if is_symlink(inode) => {
                let node = (inode.number, inode.clone());
                crate::resolve::Resolve::read_link(self.reader, &node, path)
            }
            _ => Ok(None),
        }
    }

    fn not_found(&self, path: &[u8]) -> ReadError {
        crate::resolve::Resolve::not_found(self.reader, path)
    }

    fn not_a_directory(&self, _node: &UnreachedNode, path: &[u8]) -> ReadError {
        ReadError::NotADirectory {
            path: path.to_vec(),
        }
    }

    fn too_many_links(&self, path: &[u8]) -> ReadError {
        crate::resolve::Resolve::too_many_links(self.reader, path)
    }
}

impl<R: Read + Seek> FsTree for Unreached<'_, R> {
    type Node = UnreachedNode;

    fn family(&self) -> Family {
        Family::Ext
    }

    fn max_file_bytes(&self) -> u64 {
        self.reader.max_file_bytes()
    }

    fn content_unit(&self) -> u64 {
        self.reader.content_unit()
    }

    fn passed_deviations(&self) -> &PassedDeviations {
        self.reader.passed_deviations()
    }

    fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
        self.reader.read_on_past(error)
    }

    fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, TreeEntry<UnreachedNode>) -> Result<(), E>,
    {
        let root = TreeEntry::new(Vec::new(), NodeKind::Directory, UnreachedNode(None));
        visit(self, root)?;
        let part = self.part.clone();
        let outcome = crate::walk::drive::<_, WalkFail<E>>(self, part.as_ref(), |tree, placed| {
            let Some(entry) = tree.reader.shown(placed.entry).map_err(WalkFail::Tree)? else {
                return Ok(());
            };
            let mut node = TreeEntry::new(entry.path, entry.kind, UnreachedNode(Some(entry.node)));
            node.shared = entry.shared;
            visit(tree, node).map_err(WalkFail::Visitor)
        });
        outcome.map_err(|fail| match fail {
            WalkFail::Read(e) => E::from(TreeError::from(e)),
            WalkFail::Tree(e) => E::from(e),
            WalkFail::Visitor(e) => e,
        })
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    /// An inode's own attributes, and for the root, which is none, the caller's: a directory
    /// owned as `synthesis` says, with every time zero.
    fn stat(
        &mut self,
        node: &UnreachedNode,
        synthesis: &Synthesis,
    ) -> Result<Attributes, TreeError> {
        let Some(inode) = node.inode() else {
            let mut meta = Metadata::new(synthesis.dir_mode, Timestamp::from_secs(0));
            (meta.uid, meta.gid) = (synthesis.uid, synthesis.gid);
            let mut attributes = Attributes::read(meta, Vec::new());
            attributes.synthesized = vec![
                Property::Ownership,
                Property::Permissions,
                Property::ChangeTime,
                Property::AccessTime,
                Property::ModificationTime,
            ];
            return Ok(attributes);
        };
        self.reader.stat(inode, synthesis)
    }

    fn read_bytes(
        &mut self,
        node: &UnreachedNode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        match node.inode() {
            Some(inode) => self.reader.read_bytes(inode, offset, buf),
            None => Ok(0),
        }
    }

    fn link_target(&mut self, node: &UnreachedNode) -> Result<Vec<u8>, TreeError> {
        match node.inode() {
            Some(inode) => self.reader.link_target(inode),
            None => Err(TreeError::Malformed {
                family: Family::Ext,
                detail: "the node is not a symbolic link".to_string(),
            }),
        }
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<UnreachedNode>, TreeError> {
        let node = crate::resolve::drive(self, path, true).map_err(|e| not_found_or(path, e))?;
        let kind = self.kind(&node)?;
        Ok(Child::new(crate::tree::last_name(path), kind, node))
    }

    fn list(&mut self, dir: &UnreachedNode) -> Result<Vec<Child<UnreachedNode>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Ext));
        }
        let names = self.names_in(dir, &mut 0)?;
        let mut out = Vec::new();
        for (name, pending) in crate::tree::listed(Family::Ext, self.reader.policy, names)? {
            let Some(inode) = self.follow(pending, None)? else {
                continue;
            };
            if !self.reader.shows(pending.number, &inode, None)? {
                continue;
            }
            let node = UnreachedNode(Some(inode));
            out.push(Child::new(name, self.kind(&node)?, node));
        }
        Ok(out)
    }

    fn child(
        &mut self,
        dir: &UnreachedNode,
        name: &[u8],
    ) -> Result<Option<Child<UnreachedNode>>, TreeError> {
        if !dir.is_dir() {
            return Err(crate::tree::not_a_directory(Family::Ext));
        }
        let Some(node) = crate::resolve::Resolve::find_name(self, dir, name)? else {
            return Ok(None);
        };
        let kind = self.kind(&node)?;
        Ok(Some(Child::new(name.to_vec(), kind, node)))
    }

    fn usage(&mut self) -> Result<Usage, TreeError> {
        self.reader.usage()
    }
}

impl<R: Read + Seek> Unreached<'_, R> {
    /// What `node` is, in the shared frame's words.
    fn kind(&mut self, node: &UnreachedNode) -> Result<NodeKind, TreeError> {
        match node.inode() {
            Some(inode) => super::node_kind(self.reader, inode.number, inode),
            None => Ok(NodeKind::Directory),
        }
    }
}
