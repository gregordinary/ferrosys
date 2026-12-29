//! The entry sets an exFAT directory holds for what was deleted from it, and the bytes a
//! deleted file's clusters still hold.
//!
//! Reads the volume through the [`Reader`] and writes nothing to it.
//!
//! # What a deleted entry is
//!
//! A file's entries are a set: a file entry, a stream extension, and the name entries, the file
//! entry saying how many follow it. A deleted set is one whose every entry has its in-use bit
//! clear, met before the directory's end, with as many entries behind its file entry as that
//! entry declares. The bit is the format's whole mark: an entry without it is unused, and its
//! other fields are what the set held when it was deleted, as the driver that deleted it left
//! them.
//!
//! The set's checksum is over every byte of its entries, their type bytes included, and is
//! computed with the in-use bits set. So it is computed again over the deleted set with the bits
//! set back, and a set it holds for is the set its writer wrote, none of its slots written
//! since. One it does not hold for is listed all the same and says so: some slot of it was
//! written over after the delete, and which is not known.
//!
//! # Deleted directories
//!
//! [`Reader::walk_deleted`] reads a deleted directory's sets as well, where every cluster of its
//! run is still free. It is read over the run, as a deleted file's bytes are, and each set found
//! there is held to its own checksum. A cluster is read once, whichever runs hold it, so a run
//! that reaches one already read ends there.

use std::io::{Read, Seek, Write};
use std::ops::ControlFlow;

use super::super::ondisk::{
    DIR_ENTRY_SIZE, EntryType, FileEntry, FileNameEntry, StreamExtensionEntry, entry_set_checksum,
};
use super::{
    Anomaly, Category, Claim, FIRST_CLUSTER, Location, Node, OnDeviation, PendingSet, ReadError,
    Reader, Step, Storage, decode_utf16,
};
use crate::cluster_set::ClusterSet;
use crate::deleted::{DeletedEntry, DeletedRun, DeletedWalk, Found, FreeCounts, Listed, Volume};
use crate::finding::{Findings, PassedDeviations};
use crate::path::is_hostile_component;

/// A deleted file entry's type byte: a file entry's, with the in-use bit clear.
const DELETED_FILE: u8 = EntryType::FILE.0 & !EntryType::IN_USE;

/// One deleted entry set: the name it held, what it described, where it sits, whether it is
/// whole, and what its clusters are now.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Deleted {
    /// The name the set held, as UTF-8.
    ///
    /// Always a name a directory can hold. A set whose name is `.` or `..`, is empty, or
    /// carries a path separator or a NUL, is not listed, so a path built by joining this onto
    /// its directory's stays inside the tree, as a live entry's does.
    pub name: Vec<u8>,
    /// What the set described, built as a live entry's node is: its attributes, its storage,
    /// its two lengths, and its times.
    pub node: Node,
    /// Which slot of its directory the set's file entry is, counting from zero.
    pub index: u32,
    /// Whether the set's checksum holds with the in-use bits set back: the set is the one its
    /// writer wrote. Where it does not, some slot of it was written over after the delete.
    pub intact: bool,
    /// The clusters the set names and how many of them are free now, or `None` where it names
    /// none the cluster heap holds: an empty file, or a first cluster past the heap.
    pub run: Option<DeletedRun>,
}

impl<R: Read + Seek> Reader<R> {
    /// The deleted entry sets of directory `dir`, in the order they sit in it.
    ///
    /// The directory is read up to its end. A slot past the end is not reached by any read of
    /// the directory, so nothing there is listed.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotADirectory`] where `dir` is not one, [`ReadError::WalkTooLarge`] where
    /// it holds more deleted sets than [`Limits::max_walk_entries`](crate::Limits) and the
    /// volume's directory capacity allow, a [`ReadError`] where its storage or the allocation
    /// bitmap cannot be read, and, under [`ReadPolicy::Strict`](crate::ReadPolicy::Strict), a
    /// fault in its storage.
    pub fn deleted(&mut self, dir: &Node) -> Result<Vec<Deleted>, ReadError> {
        if !dir.is_dir() {
            return Err(ReadError::NotADirectory { path: Vec::new() });
        }
        let mut found = Found::new(self.layout.cluster_count, self.deleted_cap());
        self.list_deleted(dir, None, None, &mut found)?;
        Ok(found.entries)
    }

    /// Every deleted entry set the volume holds: those of each directory a
    /// [`walk`](Self::walk) reaches, and those of each deleted directory among them, as far down
    /// as deleted directories go.
    ///
    /// A deleted directory is read where every cluster of its run is free, and only where its
    /// path is no longer than the 4096 bytes a walk builds. One that is not read says why in
    /// [`unread`](crate::DeletedWalkEntry::unread). It is read once, by the longest run a set
    /// naming its first cluster records where the walk first reaches one. It is listed under one
    /// of those sets, which [`contents`](crate::DeletedWalkEntry::contents) chooses, and each of
    /// the others says so there.
    ///
    /// # Errors
    ///
    /// The errors of [`walk`](Self::walk) and of [`deleted`](Self::deleted), and
    /// [`ReadError::WalkTooLarge`] where the volume holds more deleted sets than the bounds
    /// [`deleted`](Self::deleted) names allow in all.
    pub fn walk_deleted(&mut self) -> Result<DeletedWalk<Node, Deleted>, ReadError> {
        crate::deleted::walk(self)
    }

    /// Fill `buf` from `offset` in a deleted file's bytes as its run holds them, returning how
    /// many bytes were placed. A short fill means the file ends there.
    ///
    /// The file is as long as its stream extension records, as far as its run reaches: a run
    /// the cluster heap ends inside holds what is before the end. Past the length the stream
    /// records as written, it reads as zeros, as a live file does. A directory, and a set with
    /// no run, hold no bytes here. The run is read whatever its clusters hold now, so where
    /// [`DeletedRun::is_free`] does not hold, part of what this gives may be another file's.
    ///
    /// # Errors
    ///
    /// The errors of [`read_into`](Self::read_into) over a file whose storage is the run.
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
        let Some(run) = entry.run else {
            return Ok(0);
        };
        if entry.node.is_dir() {
            return Ok(0);
        }
        let node = run_node(entry, run, self.layout.bytes_per_cluster);
        self.fill_content(&node, offset, buf)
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
        let window = self.layout.bytes_per_cluster as usize;
        self.passed.begin_content();
        crate::io::stream(len, window, out, |at, buf| {
            self.fill_deleted(entry, at, buf)
        })
    }

    /// How many bytes [`read_deleted_into`](Self::read_deleted_into) gives of `entry`: the
    /// length its stream extension records, as far as its run holds it, and none for a
    /// directory or a set with no run. Less than [`Node::data_length`] is a file the volume does
    /// not hold whole.
    #[must_use]
    pub fn deleted_length(&self, entry: &Deleted) -> u64 {
        match entry.run {
            Some(run) if !entry.node.is_dir() => {
                run_node(entry, run, self.layout.bytes_per_cluster).data_length
            }
            _ => 0,
        }
    }

    /// The deleted entry `set` holds, or `None` where it holds no name a directory can.
    fn deleted_set(
        &mut self,
        set: PendingSet,
        free: &mut FreeCounts,
    ) -> Result<Option<Deleted>, ReadError> {
        let (index, place) = (set.index, set.place);
        let mut restored = set.bytes;
        for entry in restored.as_chunks_mut::<DIR_ENTRY_SIZE>().0 {
            entry[0] |= EntryType::IN_USE;
        }
        let file = FileEntry::read_from(&restored)?;
        let intact = entry_set_checksum(&restored) == file.set_checksum;
        let Ok(stream) = StreamExtensionEntry::read_from(&restored[DIR_ENTRY_SIZE..]) else {
            return Ok(None);
        };
        let mut units: Vec<u16> = Vec::new();
        for slot in restored[2 * DIR_ENTRY_SIZE..]
            .as_chunks::<DIR_ENTRY_SIZE>()
            .0
        {
            if EntryType(slot[0]) == EntryType::FILE_NAME {
                units.extend_from_slice(&FileNameEntry::read_from(slot)?.units);
            }
        }
        let want = usize::from(stream.name_length);
        if units.len() < want {
            return Ok(None);
        }
        units.truncate(want);
        let (name, _) = decode_utf16(&units);
        if is_hostile_component(&name) {
            return Ok(None);
        }
        // Built as a live set's node is, its lengths held to the same bounds. What a live set
        // would be reported for is no deviation of the volume's in a deleted one.
        let mut findings = Findings::new(0);
        let mut allocations = Vec::new();
        let mut quiet = OnDeviation::Collect {
            findings: &mut findings,
            allocations: &mut allocations,
            claim: Claim::Whole,
        };
        let node = self.node_of(&file, &stream, place, index, &mut quiet)?;
        let run = self.deleted_run(&node, free)?;
        Ok(Some(Deleted {
            name,
            node,
            index,
            intact,
            run,
        }))
    }

    /// Hold what the allocation bitmap says of the `clusters` clusters from `first`, a deleted
    /// file's, to the listed ranges.
    ///
    /// Any number of sets may name the same clusters, so of a list with many ranges in one run's
    /// part of the bitmap the first are what is taken in, and the account says that there are more.
    fn hold_free(&mut self, first: u32, clusters: u32) -> Result<(), ReadError> {
        let bit = u64::from(first - FIRST_CLUSTER);
        let bytes = bit / 8..(bit + u64::from(clusters)).div_ceil(8);
        let (met, more) = PassedDeviations::first_listed(self.listed_bitmap(bytes)?);
        let described = |err: &ReadError| Anomaly {
            category: Category::AllocationBitmap,
            location: Location::at_cluster(first),
            detail: format!("{err}{}", crate::deleted::FREE_IN_DOUBT),
            ..err.anomaly()
        };
        let unit = self.layout.bytes_per_sector;
        self.passed
            .hold_listed(self.policy, "the allocation bitmap", &met, described, unit)?;
        if more {
            self.passed.leave_listed();
        }
        Ok(())
    }

    /// The clusters a deleted set's node names, declared where the stream is marked
    /// consecutive and presumed so otherwise, and how many of them the allocation bitmap
    /// records as free.
    fn deleted_run(
        &mut self,
        node: &Node,
        free: &mut FreeCounts,
    ) -> Result<Option<DeletedRun>, ReadError> {
        let (first, declared) = match node.storage {
            Storage::None => return Ok(None),
            Storage::Contiguous(first) => (first, true),
            Storage::Chain(first) => (first, false),
        };
        let (per, heap) = (self.layout.bytes_per_cluster, self.layout.cluster_count);
        let Some(clusters) = DeletedRun::clusters_of(first, node.data_length, per, heap) else {
            return Ok(None);
        };
        self.hold_free(first, clusters)?;
        let free = free.of_run(first, clusters, |cluster| {
            match self.is_allocated(cluster) {
                Ok(allocated) => Ok(allocated.map(|allocated| !allocated)),
                Err(e @ ReadError::Io { .. }) => Err(e),
                Err(fault) => self.pass(fault).map(|()| None),
            }
        })?;
        Ok(Some(DeletedRun {
            first,
            clusters,
            declared,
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
        self.layout.cluster_count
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
        node.storage.first_cluster()
    }

    fn run(entry: &Deleted) -> Option<DeletedRun> {
        entry.run
    }

    fn names_directory(entry: &Deleted) -> bool {
        entry.node.is_dir()
    }

    /// The run, as consecutive clusters.
    fn directory_of(&self, entry: &Deleted, run: DeletedRun) -> Node {
        run_node(entry, run, self.layout.bytes_per_cluster)
    }

    /// A deleted directory's run ending is where it does. A driver can shorten a directory as it
    /// empties it, so the length its entry records is no sign that it held no more: only an end
    /// marker is. A live directory's storage fault answers to the policy, as a listing's does.
    fn list_deleted(
        &mut self,
        node: &Node,
        path: Option<&[u8]>,
        own: Option<u32>,
        found: &mut Found<Deleted>,
    ) -> Result<Listed, ReadError> {
        // The set being gathered.
        let mut set: Option<PendingSet> = None;
        let mut ended = false;
        let mut reads = std::mem::replace(&mut found.read, ClusterSet::new(0));
        let fault = self.for_each_slot::<ReadError>(node, Some(&mut reads), |reader, step| {
            let slot = match step {
                Step::Slot(slot) => slot,
                Step::Listed(rests) => {
                    reader.hold_directory(&rests, path)?;
                    return Ok(ControlFlow::Continue(()));
                }
            };
            let entry_type = slot.entry_type();
            if slot.mark_lost {
                // Whatever the slot held is lost, and the set it was in ends short.
                set = None;
                return Ok(ControlFlow::Continue(()));
            }
            if entry_type.is_end_of_directory() {
                ended = true;
                return Ok(ControlFlow::Break(()));
            }
            if let Some(gathered) = set.as_mut() {
                if !entry_type.in_use() && entry_type.is_secondary() {
                    gathered.push(&slot);
                    if gathered.is_complete() {
                        let gathered = set.take().expect("just checked");
                        let held = reader.deleted_set(gathered, &mut found.free)?;
                        if !found.take(held) {
                            return Err(ReadError::WalkTooLarge {
                                limit: reader.deleted_cap(),
                            });
                        }
                    }
                    return Ok(ControlFlow::Continue(()));
                }
                // A slot of the set holds something else now, so the set ends short.
                set = None;
            }
            // A stream extension and a name entry, at the least, are what a file's set holds.
            let behind = slot.bytes[1];
            if entry_type.0 == DELETED_FILE && behind >= 2 {
                set = Some(PendingSet::new(&slot, behind, false));
            }
            Ok(ControlFlow::Continue(()))
        });
        found.read = reads;
        let fault = fault?;
        if let Some(fault) = fault
            && own.is_none()
        {
            self.pass(fault)?;
        }
        Ok(Listed {
            read: true,
            cut: own.is_some() && !ended,
        })
    }
}

/// The node a deleted set's run is read as: its storage the run, consecutive, and its lengths
/// the set's as far as the run holds them, at `per` bytes a cluster.
fn run_node(entry: &Deleted, run: DeletedRun, per: u32) -> Node {
    let held = u64::from(run.clusters) * u64::from(per);
    let length = entry.node.data_length.min(held);
    Node {
        storage: Storage::Contiguous(run.first),
        data_length: length,
        valid_data_length: entry.node.valid_data_length.min(length),
        ..entry.node
    }
}
