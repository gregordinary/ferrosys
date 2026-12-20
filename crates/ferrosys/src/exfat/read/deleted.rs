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
//! there is held to its own checksum.

use std::io::{Read, Seek, Write};
use std::ops::ControlFlow;

use super::super::geometry::FIRST_CLUSTER;
use super::super::ondisk::{
    DIR_ENTRY_SIZE, EntryType, FileEntry, FileNameEntry, StreamExtensionEntry, entry_set_checksum,
};
use super::{Claim, Node, OnDeviation, ReadError, Reader, Storage, decode_utf16};
use crate::deleted::{DeletedRun, DeletedWalkEntry, Dir};
use crate::finding::Findings;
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
        let mut out = Vec::new();
        self.deleted_in(dir, false, self.deleted_cap(), &mut out)?;
        Ok(out)
    }

    /// Every deleted entry set the volume holds: those of each directory a
    /// [`walk`](Self::walk) reaches, and those of each deleted directory among them, as far down
    /// as deleted directories go.
    ///
    /// A directory's sets come in the order they sit, and a deleted directory's own come after
    /// its directory's. A deleted directory is read where every cluster of its run is free,
    /// once whichever sets name it, and only where its path is no longer than the 4096 bytes a
    /// walk builds.
    ///
    /// # Errors
    ///
    /// The errors of [`walk`](Self::walk) and of [`deleted`](Self::deleted), and
    /// [`ReadError::WalkTooLarge`] where the volume holds more deleted sets than the bounds
    /// [`deleted`](Self::deleted) names allow in all.
    pub fn walk_deleted(&mut self) -> Result<Vec<DeletedWalkEntry<Deleted>>, ReadError> {
        let mut live = vec![Dir {
            path: Vec::new(),
            node: self.root(),
            deleted: None,
        }];
        self.walk_with::<ReadError>(|_, entry| {
            if entry.node.is_dir() {
                live.push(Dir {
                    path: entry.path,
                    node: entry.node,
                    deleted: None,
                });
            }
            Ok(())
        })?;
        let (clusters, cap) = (self.layout.cluster_count, self.deleted_cap());
        let per = self.layout.bytes_per_cluster;
        crate::deleted::walk(
            live,
            clusters,
            cap,
            |dir, room| {
                let mut found = Vec::new();
                self.deleted_in(&dir.node, dir.deleted.is_some(), room, &mut found)?;
                Ok::<_, ReadError>(Some(found))
            },
            |entry: &Deleted| &entry.name,
            |entry| match entry.run {
                Some(run) if entry.node.is_dir() && run.is_free() => {
                    Some((run_node(entry, run, per), run.first))
                }
                _ => None,
            },
        )
    }

    /// Fill `buf` from `offset` in a deleted file's bytes as its run holds them, returning how
    /// many bytes were placed. A short fill means the file ends there.
    ///
    /// The file is as long as its stream extension records, as far as its run reaches: a run
    /// the cluster heap ends inside holds what is before the end. Past the length the stream
    /// records as written, it reads as zeros, as a live file does. A directory, and a set with
    /// no run, hold no bytes here. The run is read whatever its clusters hold now, so where
    /// [`DeletedRun::free`] is short of [`DeletedRun::clusters`], part of what this gives is
    /// whatever was allocated there since.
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
        let Some(run) = entry.run else {
            return Ok(0);
        };
        if entry.node.is_dir() {
            return Ok(0);
        }
        let node = run_node(entry, run, self.layout.bytes_per_cluster);
        self.read_into(&node, offset, buf)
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
        crate::io::stream(len, window, out, |at, buf| {
            self.read_deleted_into(entry, at, buf)
        })
    }

    /// How many bytes [`read_deleted_into`](Self::read_deleted_into) gives of `entry`: the
    /// length its stream extension records, as far as its run holds it, and none for a
    /// directory or a set with no run.
    #[must_use]
    pub fn deleted_length(&self, entry: &Deleted) -> u64 {
        match entry.run {
            Some(run) if !entry.node.is_dir() => {
                run_node(entry, run, self.layout.bytes_per_cluster).data_length
            }
            _ => 0,
        }
    }

    /// The most deleted sets one listing holds: what a caller allowed a walk, and the most
    /// names the volume's directories could hold.
    fn deleted_cap(&self) -> usize {
        self.limits.max_walk_entries.min(self.max_names())
    }

    /// The deleted sets of `node` onto `out`, at most `cap` of them.
    ///
    /// `deleted` is whether `node` is a deleted directory's run, whose storage ending is where
    /// the run does. A live directory's storage fault answers to the policy, as a listing's
    /// does.
    fn deleted_in(
        &mut self,
        node: &Node,
        deleted: bool,
        cap: usize,
        out: &mut Vec<Deleted>,
    ) -> Result<(), ReadError> {
        // The set being gathered: where its file entry sits, how many entries it declares
        // behind it, and its bytes so far.
        let mut set: Option<(u32, usize, Vec<u8>)> = None;
        let fault = self.for_each_slot::<ReadError>(node, None, |reader, slot| {
            let entry_type = slot.entry_type();
            if entry_type.is_end_of_directory() {
                return Ok(ControlFlow::Break(()));
            }
            if let Some((_, want, bytes)) = set.as_mut() {
                if !entry_type.in_use() && entry_type.is_secondary() {
                    bytes.extend_from_slice(&slot.bytes);
                    if bytes.len() / DIR_ENTRY_SIZE > *want {
                        let (index, _, bytes) = set.take().expect("just checked");
                        if let Some(found) = reader.deleted_set(index, bytes)? {
                            if out.len() >= cap {
                                return Err(ReadError::WalkTooLarge {
                                    limit: reader.deleted_cap(),
                                });
                            }
                            out.push(found);
                        }
                    }
                    return Ok(ControlFlow::Continue(()));
                }
                // A slot of the set holds something else now, so the set ends short.
                set = None;
            }
            // A stream extension and a name entry, at the least, are what a file's set holds.
            let behind = usize::from(slot.bytes[1]);
            if entry_type.0 == DELETED_FILE && behind >= 2 {
                set = Some((slot.index, behind, slot.bytes.to_vec()));
            }
            Ok(ControlFlow::Continue(()))
        })?;
        if !deleted && let Some(fault) = fault {
            self.pass(fault)?;
        }
        Ok(())
    }

    /// The deleted entry `bytes` hold, a set whose file entry sits at slot `index`, or `None`
    /// where they hold no name a directory can.
    fn deleted_set(&mut self, index: u32, bytes: Vec<u8>) -> Result<Option<Deleted>, ReadError> {
        let mut restored = bytes;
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
        let node = self.node_of(&file, &stream, index, &mut quiet)?;
        let run = self.deleted_run(&node)?;
        Ok(Some(Deleted {
            name,
            node,
            index,
            intact,
            run,
        }))
    }

    /// The clusters a deleted set's node names, declared where the stream is marked
    /// consecutive and presumed so otherwise, and how many of them the allocation bitmap
    /// records as free.
    fn deleted_run(&mut self, node: &Node) -> Result<Option<DeletedRun>, ReadError> {
        let (first, declared) = match node.storage {
            Storage::None => return Ok(None),
            Storage::Contiguous(first) => (first, true),
            Storage::Chain(first) => (first, false),
        };
        let heap = self.layout.cluster_count;
        if first < FIRST_CLUSTER || first - FIRST_CLUSTER >= heap {
            return Ok(None);
        }
        let per = u64::from(self.layout.bytes_per_cluster).max(1);
        let length = node.data_length.div_ceil(per).max(1);
        let left = u64::from(heap - (first - FIRST_CLUSTER));
        // At most `left`, which is a cluster count and so a `u32`.
        let clusters = length.min(left) as u32;
        let mut free = 0;
        for cluster in first..first + clusters {
            if self.is_allocated(cluster)? == Some(false) {
                free += 1;
            }
        }
        Ok(Some(DeletedRun {
            first,
            clusters,
            declared,
            free,
        }))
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
