//! The entries a FAT directory holds for what was deleted from it, and the bytes a deleted
//! file's clusters still hold.
//!
//! Reads the volume through the [`Reader`] and writes nothing to it.
//!
//! # What a deleted entry is
//!
//! A short entry whose first byte is the format's deletion mark, `0xE5`, met before the
//! directory's end marker. Its other fields are read as a live entry's are: its attributes,
//! times, first cluster and length are what the entry held when it was deleted, as the driver
//! that deleted it left them.
//!
//! The mark overwrites the short name's first byte, and the ordinal byte of each long-name slot
//! in front of it. Each slot keeps its checksum, which is over all eleven bytes of the short
//! name, the first included. Each step of that checksum is a rotation and then an addition, so
//! each value of the first byte gives a different checksum, and a deleted long-name run gives
//! back the byte the mark overwrote. The checksum is spent doing that, so what ties the run to the
//! entry is where it sits: the deleted long-name slots immediately in front of the entry,
//! carrying one checksum, back to the slot that holds the end of the name, padded after it as
//! the format pads a name. A run whose checksum gives a byte no short name begins with is some
//! other entry's, and the entry has no long name.
//!
//! A name's end is in the slot furthest from its entry, which is the first a later entry is
//! written over. What is left then is the front of the name. A name of a whole number of slots
//! is stored with nothing after it, and the two look the same: the ordinal that would tell them
//! apart is the byte the mark overwrote. [`Deleted::name_end_seen`] says which names end in a
//! slot that shows it.
//!
//! Without a long name the first byte is lost, and the short name is written with `?` there:
//! a character no short name holds, so it cannot be read as one that was there.
//!
//! # Deleted directories
//!
//! [`Reader::walk_deleted`] reads a deleted directory's entries as well, where the cluster its
//! entry names is still free and still begins with the directory's own `.` entry naming that
//! cluster. That cluster is all of the directory read: a FAT directory records no length and its
//! chain is gone, so its first cluster is as much of it as the volume still names. One with no
//! end marker in it is marked [`cut`](crate::DeletedDirectory::cut), since the directory may have
//! gone on.

use std::io::{Read, Seek, Write};
use std::ops::ControlFlow;

use super::super::name::{MAX_NAME_UNITS, is_reserved_short_byte_at};
use super::super::ondisk::{
    Attributes as DirAttributes, DIR_ENTRY_SIZE, LFN_CHARS_PER_ENTRY, LFN_MAX_ENTRIES, LFN_PADDING,
    LfnEntry, NAME_DELETED, NAME_END,
};
use super::super::table;
use super::{
    DOT_NAMES, Location, Node, ReadError, Reader, Slot, Step, Storage, decode_utf16, first_cluster,
    node_of, raw_bytes, render_short,
};
use crate::cluster_set::ClusterSet;
use crate::deleted::{DeletedEntry, DeletedRun, DeletedWalk, Found, FreeCounts, Listed, Volume};
use crate::finding::PassedDeviations;
use crate::path::is_hostile_component;

/// What a short name's lost first byte is written as: a character the format reserves in a
/// short name, so it stands for a byte that is not known rather than for one that was there.
const LOST_BYTE: u8 = b'?';

/// One deleted directory entry: the name it held, what it described, where it sits, and what
/// its clusters are now.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Deleted {
    /// The name the entry held: its long name where a deleted long-name run is its own, and
    /// otherwise its short name, rendered with its dot and with `?` for its first byte.
    ///
    /// Always a name a directory can hold. An entry whose name is `.` or `..`, or carries a
    /// path separator or a NUL, is not listed, so a path built by joining this onto its
    /// directory's stays inside the tree, as a live entry's does.
    pub name: Vec<u8>,
    /// The short name, rendered with its dot and the padding trimmed. Its first byte is the one
    /// the long name's checksum gives, or `?` where the entry has no long name to give it.
    pub short_name: Vec<u8>,
    /// Whether [`name`](Self::name) came from long-name slots. Where it did not, the short
    /// name's first byte is lost.
    pub has_long_name: bool,
    /// Whether [`name`](Self::name) is known to reach its end. A long name whose slots show no
    /// end may be the front of a longer one, the rest written over, or one that fills its slots
    /// exactly. A short name is always whole but for its first byte.
    pub name_end_seen: bool,
    /// What the entry described, built as a live entry's node is: its attributes, its length,
    /// its first cluster, and its times.
    pub node: Node,
    /// Which slot of its directory the entry is, counting from zero.
    pub index: u32,
    /// The clusters the entry names and how many of them are free now, or `None` where it
    /// names none the cluster heap holds: an empty file, or a first cluster past the heap.
    pub run: Option<DeletedRun>,
}

impl<R: Read + Seek> Reader<R> {
    /// The deleted entries of directory `dir`, in the order they sit in it.
    ///
    /// The directory is read up to its end marker. A slot past the marker is not reached by
    /// any read of the directory, so nothing there is listed.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotADirectory`] where `dir` is not one, [`ReadError::WalkTooLarge`] where
    /// it holds more deleted entries than [`Limits::max_walk_entries`](crate::Limits) and the
    /// volume's directory capacity allow, a [`ReadError`] where its storage or the allocation
    /// table cannot be read, and, under [`ReadPolicy::Strict`](crate::ReadPolicy::Strict), a
    /// fault in its chain.
    pub fn deleted(&mut self, dir: &Node) -> Result<Vec<Deleted>, ReadError> {
        if !dir.is_dir() {
            return Err(ReadError::NotADirectory { path: Vec::new() });
        }
        let mut found = Found::new(self.layout.clusters, self.deleted_cap());
        self.list_deleted(dir, None, None, &mut found)?;
        Ok(found.entries)
    }

    /// Every deleted entry the volume holds: those of each directory a [`walk`](Self::walk)
    /// reaches, and those of each deleted directory among them, as far down as deleted
    /// directories go.
    ///
    /// A deleted directory is read where the cluster its entry names is free and begins with its
    /// `.` entry naming that cluster, and only where its path is no longer than the 4096 bytes a
    /// walk builds. One that is not read says why in
    /// [`unread`](crate::DeletedWalkEntry::unread). It is read once and listed under one of the
    /// entries that name it, which [`contents`](crate::DeletedWalkEntry::contents) chooses, and
    /// each of the others says so there.
    ///
    /// # Errors
    ///
    /// The errors of [`walk`](Self::walk) and of [`deleted`](Self::deleted), and
    /// [`ReadError::WalkTooLarge`] where the volume holds more deleted entries than the bounds
    /// [`deleted`](Self::deleted) names allow in all.
    pub fn walk_deleted(&mut self) -> Result<DeletedWalk<Node, Deleted>, ReadError> {
        crate::deleted::walk(self)
    }

    /// Fill `buf` from `offset` in a deleted file's bytes as its run holds them, returning how
    /// many bytes were placed. A short fill means the file ends there.
    ///
    /// The file is as long as its entry records, as far as its run reaches: a run the cluster
    /// heap ends inside holds what is before the end. A directory, and an entry with no run,
    /// hold no bytes here. The run is read whatever its clusters hold now, so where
    /// [`DeletedRun::is_free`] does not hold, part of what this gives may be another file's.
    ///
    /// # Errors
    ///
    /// A [`ReadError`] where the source cannot be read, and, under
    /// [`ReadPolicy::Strict`](crate::ReadPolicy::Strict), where it ends before the run does;
    /// a lenient read gives zeros for the bytes past its end.
    pub fn read_deleted_into(
        &mut self,
        entry: &Deleted,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.passed.begin_content();
        self.fill_deleted(entry, offset, buf)
    }

    /// [`read_deleted_into`](Self::read_deleted_into), as one part of a read of the file already
    /// begun.
    fn fill_deleted(
        &mut self,
        entry: &Deleted,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        let len = self.deleted_length(entry);
        let Some(run) = entry.run else {
            return Ok(0);
        };
        if offset >= len || buf.is_empty() {
            return Ok(0);
        }
        let per = u64::from(self.layout.bytes_per_cluster());
        let want = buf
            .len()
            .min(usize::try_from(len - offset).unwrap_or(usize::MAX));
        self.hold_entry(&entry.node, offset..offset + want as u64)?;
        let mut done = 0usize;
        while done < want {
            let at = offset + done as u64;
            // Inside the run, which the heap holds whole: `len` is at most the run's bytes.
            let cluster = run.first + (at / per) as u32;
            let within = (at % per) as usize;
            let take = (per as usize - within).min(want - done);
            let (bytes, short) = self.read_cluster(cluster)?;
            if let Some(short) = short {
                self.pass_contents(&entry.node, short)?;
            }
            self.hold_contents(cluster, within, bytes.len(), take, at)?;
            crate::io::fill_from(&mut buf[done..done + take], &bytes, within);
            done += take;
        }
        Ok(done)
    }

    /// Stream a deleted file's bytes into `out`, as [`read_deleted_into`](Self::read_deleted_into)
    /// gives them, returning how many were written.
    ///
    /// # Errors
    ///
    /// [`ReadError::FileTooLarge`] where what the run gives is longer than
    /// [`Limits::max_file_bytes`](crate::Limits), the errors of
    /// [`read_deleted_into`](Self::read_deleted_into), and whatever `out` returns.
    pub fn read_deleted_to(&mut self, entry: &Deleted, out: impl Write) -> Result<u64, ReadError> {
        let len = self.deleted_length(entry);
        if len > self.limits.max_file_bytes {
            return Err(ReadError::FileTooLarge {
                size: len,
                limit: self.limits.max_file_bytes,
            });
        }
        let window = self.layout.bytes_per_cluster() as usize;
        self.passed.begin_content();
        crate::io::stream(len, window, out, |at, buf| {
            self.fill_deleted(entry, at, buf)
        })
    }

    /// How many bytes [`read_deleted_into`](Self::read_deleted_into) gives of `entry`: the
    /// length its entry records, as far as its run holds it, and none for a directory or an
    /// entry with no run. Less than [`Node::size`] is a file the volume does not hold whole.
    #[must_use]
    pub fn deleted_length(&self, entry: &Deleted) -> u64 {
        match entry.run {
            Some(run) if !entry.node.is_dir() => u64::from(entry.node.size)
                .min(u64::from(run.clusters) * u64::from(self.layout.bytes_per_cluster())),
            _ => 0,
        }
    }

    /// The deleted entry in `slot`, with `slots` the deleted long-name slots
    /// immediately in front of it, or `None` where its name is not one a directory can hold.
    fn deleted_entry(
        &mut self,
        slot: &Slot,
        slots: &[LfnEntry],
        free: &mut FreeCounts,
    ) -> Result<Option<Deleted>, ReadError> {
        let (entry, index) = (&slot.entry, slot.index);
        let charset = self.charset;
        let long = long_name(&entry.name, slots);
        let mut field = entry.name;
        field[0] = long.as_ref().map_or(LOST_BYTE, |long| long.first);
        let short_name = charset.decode(&render_short(&field, entry.case_flags, charset));
        let (name, has_long_name, name_end_seen) = match long {
            Some(long) => (decode_utf16(&long.units).0, true, long.ends),
            None => (short_name.clone(), false, true),
        };
        if is_hostile_component(&name) {
            return Ok(None);
        }
        let node = node_of(entry, self.layout.fat_type, &self.clock, slot.at);
        let run = self.deleted_run(&node, free)?;
        Ok(Some(Deleted {
            name,
            short_name,
            has_long_name,
            name_end_seen,
            node,
            index,
            run,
        }))
    }

    /// Hold what the allocation table says of the `clusters` clusters from `first`, a deleted
    /// file's, to the listed ranges.
    ///
    /// Any number of entries may name the same clusters, so of a list with many ranges in one
    /// run's part of the table the first are what is taken in, and the account says that there are
    /// more.
    fn hold_free(&mut self, first: u32, clusters: u32) -> Result<(), ReadError> {
        let (met, more) = PassedDeviations::first_listed(self.listed_links(first, clusters));
        let at = Location {
            cluster: Some(first),
            ..Location::default()
        };
        self.hold_table(&met, at, crate::deleted::FREE_IN_DOUBT)?;
        if more {
            self.passed.leave_listed();
        }
        Ok(())
    }

    /// The clusters a deleted entry's node names, presumed contiguous, and how many of them
    /// the allocation table records as free.
    fn deleted_run(
        &mut self,
        node: &Node,
        free: &mut FreeCounts,
    ) -> Result<Option<DeletedRun>, ReadError> {
        let Storage::Chain(first) = node.storage else {
            return Ok(None);
        };
        let length = if node.is_dir() {
            0
        } else {
            u64::from(node.size)
        };
        let per = self.layout.bytes_per_cluster();
        let Some(clusters) = DeletedRun::clusters_of(first, length, per, self.layout.clusters)
        else {
            return Ok(None);
        };
        self.hold_free(first, clusters)?;
        let free = free.of_run(first, clusters, |cluster| match self.table_entry(cluster) {
            Ok(entry) => Ok(Some(entry == table::FREE)),
            Err(e @ ReadError::Io { .. }) => Err(e),
            Err(fault) => self.pass(fault).map(|()| None),
        })?;
        Ok(Some(DeletedRun {
            first,
            clusters,
            declared: false,
            free,
        }))
    }
}

impl crate::sealed::Sealed for Deleted {}

impl DeletedEntry for Deleted {
    fn name(&self) -> &[u8] {
        &self.name
    }
}

impl<R: Read + Seek> Volume for Reader<R> {
    type Node = Node;
    type Entry = Deleted;
    type Error = ReadError;

    fn cluster_count(&self) -> u32 {
        self.layout.clusters
    }

    /// What a caller allowed a walk, and the most names the volume's directories could hold.
    fn deleted_cap(&self) -> usize {
        self.limits.max_walk_entries.min(self.max_names())
    }

    fn root_directory(&self) -> Node {
        self.root()
    }

    fn each_live(&mut self, visit: &mut dyn FnMut(&[u8], &Node)) -> Result<(), ReadError> {
        self.walk_with(|_, entry| {
            visit(&entry.path, &entry.node);
            Ok(())
        })
    }

    fn is_directory(node: &Node) -> bool {
        node.is_dir()
    }

    fn begins_at(node: &Node) -> Option<u32> {
        match node.storage {
            Storage::Chain(first) => Some(first),
            Storage::None | Storage::RootRegion => None,
        }
    }

    fn run(entry: &Deleted) -> Option<DeletedRun> {
        entry.run
    }

    fn names_directory(entry: &Deleted) -> bool {
        entry.node.is_dir()
    }

    fn directory_of(&self, entry: &Deleted, _run: DeletedRun) -> Node {
        entry.node
    }

    /// A deleted directory's `.` entry must name `own`, and one whose first slot is not that
    /// entry is not read. A fault where its chain would go on is where it ends, since a deleted
    /// directory's chain is free. A live directory's chain fault answers to the policy, as a
    /// listing's does.
    fn list_deleted(
        &mut self,
        node: &Node,
        path: Option<&[u8]>,
        own: Option<u32>,
        found: &mut Found<Deleted>,
    ) -> Result<Listed, ReadError> {
        let fat_type = self.layout.fat_type;
        // The deleted long-name slots immediately in front of the slot being read, nearest last.
        let mut slots: Vec<LfnEntry> = Vec::new();
        let mut read = own.is_none();
        let mut ended = false;
        let mut reads = std::mem::replace(&mut found.read, ClusterSet::new(0));
        // What the storage of a deleted directory rests on, held back until its first slot says
        // that it is read as one.
        let mut held_back = Vec::new();
        let fault = self.for_each_slot::<ReadError>(node, Some(&mut reads), |reader, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    if read {
                        reader.hold_directory(&rests, path)?;
                    } else {
                        held_back.push(rests);
                    }
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let entry = slot.entry;
            if let Some(own) = own
                && slot.index == 0
            {
                read = entry.name == *DOT_NAMES[0]
                    && entry.attributes.contains(DirAttributes::DIRECTORY)
                    && first_cluster(&entry, fat_type) == own;
                let slot = reader.listed.within(slot.at, DIR_ENTRY_SIZE as u64);
                let judged = slot.count() > 0;
                for rests in held_back.drain(..) {
                    if read || judged {
                        reader.hold_directory(&rests, path)?;
                    }
                }
                return Ok(if read {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                });
            }
            match entry.name[0] {
                // Whatever the slot held is lost, and it is in front of no entry.
                NAME_END if slot.mark_lost => slots.clear(),
                NAME_END => {
                    ended = true;
                    return Ok(ControlFlow::Break(()));
                }
                NAME_DELETED if entry.attributes.is_long_name() => {
                    if slots.len() == LFN_MAX_ENTRIES {
                        slots.remove(0);
                    }
                    slots.push(LfnEntry::read_from(&raw_bytes(&entry))?);
                }
                NAME_DELETED => {
                    let run = std::mem::take(&mut slots);
                    // A label is the volume's name and not an entry of the tree, deleted or not.
                    if !entry.attributes.contains(DirAttributes::VOLUME_ID) {
                        let held = reader.deleted_entry(&slot, &run, &mut found.free)?;
                        if !found.take(held) {
                            return Err(ReadError::WalkTooLarge {
                                limit: reader.deleted_cap(),
                            });
                        }
                    }
                }
                _ => slots.clear(),
            }
            Ok(ControlFlow::Continue(()))
        });
        found.read = reads;
        if let Some(fault) = fault?
            && own.is_none()
        {
            self.pass(fault)?;
        }
        Ok(Listed {
            read,
            cut: own.is_some() && !ended,
        })
    }
}

/// What a deleted run of long-name slots holds.
struct LongName {
    /// The name's units.
    units: Vec<u16>,
    /// The first byte its checksum gives the short name.
    first: u8,
    /// Whether a slot of the run shows the name's end.
    ends: bool,
}

/// The long name a deleted run of long-name slots holds for the short name field `field`, or
/// `None` where the run is not the entry's.
///
/// `slots` are the deleted long-name slots immediately in front of the entry, nearest last.
/// Nearest is the name's first thirteen units, so they are taken from the back, while their
/// checksum is the nearest one's, up to and including the slot that holds the end of the name.
fn long_name(field: &[u8; 11], slots: &[LfnEntry]) -> Option<LongName> {
    let checksum = slots.last()?.checksum;
    let mut units = Vec::with_capacity(slots.len() * LFN_CHARS_PER_ENTRY);
    for slot in slots.iter().rev() {
        if slot.checksum != checksum {
            break;
        }
        units.extend_from_slice(&slot.name);
        if slot.name.iter().any(|&u| u == 0 || u == LFN_PADDING) {
            break;
        }
    }
    // A name ends at a zero unit and is padded after it, or fills its slots exactly. A run
    // padded otherwise is not a name as the format writes one.
    let end = units.iter().position(|&u| u == 0 || u == LFN_PADDING);
    if let Some(end) = end {
        let after = if units[end] == 0 { end + 1 } else { end };
        if !units[after..].iter().all(|&u| u == LFN_PADDING) {
            return None;
        }
        units.truncate(end);
    }
    if units.is_empty() || units.len() > MAX_NAME_UNITS {
        return None;
    }
    let first = first_byte(field, checksum);
    begins_short_name(first).then_some(LongName {
        units,
        first,
        ends: end.is_some(),
    })
}

/// The first byte of the short name field `field` that gives `checksum`, the rest of the
/// field as it stands.
///
/// The checksum folds the field's bytes in order, each step rotating the running value right
/// by one and adding the next byte, starting from zero, so after the first step the value is
/// the first byte. Each later step is undone from the checksum back: subtract the byte, rotate
/// left by one.
fn first_byte(field: &[u8; 11], checksum: u8) -> u8 {
    field[1..]
        .iter()
        .rev()
        .fold(checksum, |sum, &byte| sum.wrapping_sub(byte).rotate_left(1))
}

/// Whether a short name field may begin with `byte`: not either mark a first byte is read as,
/// not a lower-case letter, which a short name stores in upper case, and not a byte the
/// format reserves there.
fn begins_short_name(byte: u8) -> bool {
    byte != NAME_END
        && byte != NAME_DELETED
        && !byte.is_ascii_lowercase()
        && !is_reserved_short_byte_at(byte, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat::ondisk::lfn_checksum;

    #[test]
    fn the_first_byte_comes_back_from_the_checksum_for_every_value_it_can_take() {
        let mut field = *b"LONGNA~1TXT";
        for byte in 0..=u8::MAX {
            field[0] = byte;
            assert_eq!(first_byte(&field, lfn_checksum(&field)), byte);
        }
    }

    #[test]
    fn each_first_byte_gives_its_own_checksum() {
        let mut field = *b"XHORT   TXT";
        let mut seen = [false; 256];
        for byte in 0..=u8::MAX {
            field[0] = byte;
            let sum = usize::from(lfn_checksum(&field));
            assert!(!seen[sum], "two first bytes give checksum {sum:#04x}");
            seen[sum] = true;
        }
    }

    fn slot(units: &str, checksum: u8) -> LfnEntry {
        let mut name = [LFN_PADDING; LFN_CHARS_PER_ENTRY];
        let text: Vec<u16> = units.encode_utf16().collect();
        name[..text.len()].copy_from_slice(&text);
        if text.len() < LFN_CHARS_PER_ENTRY {
            name[text.len()] = 0;
        }
        LfnEntry {
            order: NAME_DELETED,
            name,
            checksum,
        }
    }

    #[test]
    fn a_run_in_front_of_its_entry_gives_the_name_and_the_first_byte() {
        let field = *b"LONGNA~1TXT";
        let checksum = lfn_checksum(&field);
        let mut deleted = field;
        deleted[0] = NAME_DELETED;
        // As they sit: the slot with the name's end first, then the one nearest the entry.
        let slots = [slot("ort.txt", checksum), slot("Long Name Rep", checksum)];
        let long = long_name(&deleted, &slots).expect("the run is the entry's");
        assert_eq!(
            String::from_utf16(&long.units).unwrap(),
            "Long Name Report.txt"
        );
        assert_eq!(long.first, b'L');
        assert!(long.ends);
    }

    #[test]
    fn a_slot_with_another_checksum_ends_the_run_before_it() {
        let field = *b"SHORTN~1TXT";
        let checksum = lfn_checksum(&field);
        let slots = [
            slot("other", checksum.wrapping_add(1)),
            slot("a.txt", checksum),
        ];
        let long = long_name(&field, &slots).expect("the nearest slot is a whole name");
        assert_eq!(String::from_utf16(&long.units).unwrap(), "a.txt");
    }

    #[test]
    fn a_run_whose_checksum_gives_a_byte_no_short_name_begins_with_is_not_the_entrys() {
        let mut field = *b"?ONGNA~1TXT";
        // A checksum that solves to a lower-case letter in the first byte.
        field[0] = b'a';
        let checksum = lfn_checksum(&field);
        assert!(long_name(&field, &[slot("anything", checksum)]).is_none());
        // And to a space, which would be the name beginning with its own padding.
        field[0] = b' ';
        let checksum = lfn_checksum(&field);
        assert!(long_name(&field, &[slot("anything", checksum)]).is_none());
    }

    #[test]
    fn a_run_padded_otherwise_than_the_format_pads_is_not_a_name() {
        let field = *b"BADPAD~1TXT";
        let checksum = lfn_checksum(&field);
        let mut torn = slot("ab", checksum);
        torn.name[5] = u16::from(b'x');
        assert!(long_name(&field, &[torn]).is_none());
    }

    #[test]
    fn a_run_with_no_end_in_it_says_so() {
        // A name that fills its slots exactly, and the front of a longer one, are the same
        // slots.
        let field = *b"THIRTE~1   ";
        let checksum = lfn_checksum(&field);
        let full = "thirteen char";
        assert_eq!(full.len(), LFN_CHARS_PER_ENTRY);
        let long = long_name(&field, &[slot(full, checksum)]).expect("the units held");
        assert_eq!(String::from_utf16(&long.units).unwrap(), full);
        assert!(!long.ends);
    }
}
