//! What the deleted entries of a FAT or exFAT volume come to: the clusters each names and how
//! many of them are free, and the walk that reaches every one of them.
//!
//! The value types the two families' readers build, and a traversal over [`Volume`], which is
//! what a family answers for it. Finding the entries in a directory is the family's.
//!
//! # What a walk holds
//!
//! A deleted entry costs its own name and fields, and a directory its name once, however deep
//! either sits: a path is joined when it is asked for. Each cluster is read as directory
//! storage once, whichever entries name it, and the free counts are taken from a running sum,
//! so the walk's cost is the volume's and not its entries times the clusters they claim.

use std::collections::HashMap;

use crate::cluster_set::ClusterSet;
use crate::policy::MAX_PATH;
use crate::sealed::Sealed;

/// The clusters a deleted directory entry names, how the reader knows them, and how many of
/// them the volume records as free now.
///
/// An entry records its first cluster and its length. Where its other clusters are is a
/// property of how the file was stored: an exFAT stream marked as one contiguous run declares
/// them, and every other file reaches them through the allocation table. The table is not
/// followed for a deleted file, since nothing in it tells a deleted file's links from what was
/// allocated since. So a run is either the one the entry declares, or the one the first
/// cluster and the length make if the file was stored contiguously. For a file that was
/// fragmented, the second kind is right up to the end of its first fragment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct DeletedRun {
    /// The first cluster the entry names.
    pub first: u32,
    /// How many clusters the run holds: the entry's length in whole clusters and at least one,
    /// as far as the cluster heap goes. A FAT directory records no length, and its run is the
    /// one cluster its entry names.
    pub clusters: u32,
    /// Whether the entry declares the run, as an exFAT stream marked contiguous does. Where it
    /// does not, the run is presumed from the first cluster and the length.
    pub declared: bool,
    /// How many of the run's clusters the volume records as free now: in the allocation table
    /// on FAT, in the allocation bitmap on exFAT. [`None`] where what records some cluster of
    /// the run could not be read, which a lenient read goes on past.
    ///
    /// A cluster that is not free is allocated now. That is to a file written since the
    /// deletion, whose bytes it then holds, or to this file under another name: a rename and a
    /// move leave a deleted entry behind and the clusters as they were. The live name a run
    /// begins under, where there is one, is [`DeletedWalkEntry::live`].
    pub free: Option<u32>,
}

impl DeletedRun {
    /// Whether every cluster of the run is known to be free now, so nothing live holds any of
    /// it. A file written there since and deleted in its turn leaves its bytes in free clusters
    /// too, and where its entry is still there it is the run's [`DeletedWalkEntry::shared`].
    #[must_use]
    pub const fn is_free(&self) -> bool {
        matches!(self.free, Some(free) if free == self.clusters)
    }

    /// The clusters from `first` that `length` bytes take, in clusters of `per` bytes, on a
    /// volume of `heap` clusters: at least one, and as far as the heap goes. [`None`] where
    /// the heap does not hold `first`.
    pub(crate) fn clusters_of(first: u32, length: u64, per: u32, heap: u32) -> Option<u32> {
        let index = first
            .checked_sub(FIRST_CLUSTER)
            .filter(|&index| index < heap)?;
        let wanted = length.div_ceil(u64::from(per).max(1)).max(1);
        // At most what is left of the heap, which is a cluster count and so a `u32`.
        Some(wanted.min(u64::from(heap - index)) as u32)
    }
}

/// The number both formats give a volume's first cluster.
const FIRST_CLUSTER: u32 = 2;

/// A family's deleted entry, as [`DeletedWalk`] joins its name to a path.
///
/// Sealed: the FAT and exFAT entries are the two there are.
pub trait DeletedEntry: Sealed {
    /// The name the entry held.
    fn name(&self) -> &[u8];
}

/// One directory a walk of the deleted entries read: a live one, or a deleted one found in it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct DeletedDirectory<N> {
    /// The directory holding it, by its index in [`DeletedWalk::directories`]. [`None`] for the
    /// root.
    pub parent: Option<usize>,
    /// Its name there. Empty for the root.
    pub name: Vec<u8>,
    /// What it is read as. For a deleted directory that several entries name, the one of them
    /// recording the longest run is what gives this.
    pub node: N,
    /// For a deleted directory, the entry it is listed under, by its index in
    /// [`DeletedWalk::entries`]. [`None`] for a live one.
    pub entry: Option<usize>,
    /// Whether the directory may hold entries past what was read of it: a deleted one whose
    /// storage was read to its last slot with no end marker met, or ended early. A FAT directory
    /// records no length, and what is left of a deleted one's chain is its first cluster.
    pub cut: bool,
    /// How long its path is.
    path_len: usize,
}

/// One deleted entry a walk reached: the entry, the directory it was found in, and what else on
/// the volume names the same clusters.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct DeletedWalkEntry<E> {
    /// The entry, as the family describes one.
    pub entry: E,
    /// The directory it was found in, by its index in [`DeletedWalk::directories`].
    pub directory: usize,
    /// For a directory whose storage was read, the directory it was read as, by its index in
    /// [`DeletedWalk::directories`]. What was in it is listed there and there alone.
    ///
    /// A rename leaves a deleted entry of the old name, so a directory renamed and then deleted
    /// has two that name one cluster. The storage is read once, and every one of them has this
    /// one index. It is listed under the last of them that the walk reaches at the first level
    /// any is at, which within one directory is the one in the later slot. So an entry in a live
    /// directory comes before one in a deleted directory. Where that directory's
    /// [`entry`](DeletedDirectory::entry) is another, this entry is another name of it, and
    /// nothing on the volume says which was the later.
    ///
    /// [`None`] for a file, and for a directory that was not read, which has
    /// [`unread`](Self::unread).
    pub contents: Option<usize>,
    /// For a directory whose storage was not read, why. [`None`] for a file and for a directory
    /// that was read.
    pub unread: Option<DeletedUnread>,
    /// Another deleted entry whose run holds a cluster this one's holds, by its index in
    /// [`DeletedWalk::entries`]. [`None`] where no other does.
    ///
    /// The clusters hold the bytes of one of them. That is this one's where the two are names of
    /// one file, as a rename leaves, or where this one was written last. Otherwise it is the
    /// other's, wherever the two meet.
    pub shared: Option<usize>,
    /// The live file or directory whose storage begins at this entry's first cluster, by its
    /// index for [`DeletedWalk::live_path`]: the entry's own file under the name it has now, or
    /// one written there since. [`None`] where there is none.
    pub live: Option<usize>,
}

/// Why a walk did not read what a deleted directory's entry names.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum DeletedUnread {
    /// The entry names no cluster of the volume.
    NoCluster,
    /// Some of its clusters are not known to be free, so they may be another file's.
    NotFree,
    /// On FAT, its cluster does not begin with the directory's own `.` entry.
    NoDirectory,
    /// Its first cluster was read as part of another directory, which lists what is in it.
    PartOfAnother,
    /// Its path is longer than a walk builds.
    PathTooLong,
}

impl DeletedUnread {
    /// Its name in a document.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCluster => "no cluster",
            Self::NotFree => "not free",
            Self::NoDirectory => "no directory",
            Self::PartOfAnother => "part of another",
            Self::PathTooLong => "path too long",
        }
    }
}

impl std::fmt::Display for DeletedUnread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoCluster => "its entry names no cluster of the volume",
            Self::NotFree => "its clusters are not all known to be free",
            Self::NoDirectory => "its cluster does not begin as a directory does",
            Self::PartOfAnother => "its first cluster was read as part of another directory",
            Self::PathTooLong => "its path is too long",
        })
    }
}

/// Every deleted entry a walk of a volume reached, and the directories it found them in.
///
/// Names are held once and paths are joined when asked for, by [`path`](Self::path) for an
/// entry, [`directory_path`](Self::directory_path) for a directory and
/// [`live_path`](Self::live_path) for a live name. A path is absolute from the volume's root,
/// `/`-joined and beginning with `/`, and the root's own is empty.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeletedWalk<N, E> {
    directories: Vec<DeletedDirectory<N>>,
    entries: Vec<DeletedWalkEntry<E>>,
    /// Live names, each by the directory holding it.
    live: Vec<(usize, Vec<u8>)>,
    unlisted: u64,
}

impl<N, E> DeletedWalk<N, E> {
    /// The directories read: the live ones first, in the order a walk of the live tree reaches
    /// them, the root the first of all, and then the deleted ones.
    #[must_use]
    pub fn directories(&self) -> &[DeletedDirectory<N>] {
        &self.directories
    }

    /// The deleted entries: those of each live directory, in the directories' order, then those
    /// of the deleted directories among them, and so on down. A directory's come in the order
    /// they sit in it.
    #[must_use]
    pub fn entries(&self) -> &[DeletedWalkEntry<E>] {
        &self.entries
    }

    /// How many deleted entries were met whose name is none a directory can hold, and which are
    /// not among [`entries`](Self::entries): `.`, `..`, an empty name, one with a path separator
    /// or a NUL, or an exFAT set whose name entries do not hold the name it declares.
    #[must_use]
    pub fn unlisted(&self) -> u64 {
        self.unlisted
    }

    /// The path of the directory at `index` in [`directories`](Self::directories).
    ///
    /// # Panics
    ///
    /// Where there is no such directory.
    #[must_use]
    pub fn directory_path(&self, index: usize) -> Vec<u8> {
        let mut path = vec![0; self.directories[index].path_len];
        let mut end = path.len();
        let mut at = index;
        // Every directory's parent is before it, so this ends at the root.
        while let Some(parent) = self.directories[at].parent {
            let name = &self.directories[at].name;
            path[end - name.len()..end].copy_from_slice(name);
            end -= name.len() + 1;
            path[end] = b'/';
            at = parent;
        }
        path
    }

    /// The path of the live name at `index`, which is a [`DeletedWalkEntry::live`].
    ///
    /// # Panics
    ///
    /// Where there is no such name.
    #[must_use]
    pub fn live_path(&self, index: usize) -> Vec<u8> {
        let (directory, name) = &self.live[index];
        self.below(*directory, name)
    }

    /// The path of `name` in the directory at `index`.
    fn below(&self, index: usize, name: &[u8]) -> Vec<u8> {
        let mut path = self.directory_path(index);
        path.push(b'/');
        path.extend_from_slice(name);
        path
    }
}

impl<N, E: DeletedEntry> DeletedWalk<N, E> {
    /// The path of the entry at `index` in [`entries`](Self::entries): its directory's, and its
    /// name.
    ///
    /// # Panics
    ///
    /// Where there is no such entry.
    #[must_use]
    pub fn path(&self, index: usize) -> Vec<u8> {
        let found = &self.entries[index];
        self.below(found.directory, found.entry.name())
    }
}

/// What a family's reader answers for a walk of its volume's deleted entries.
pub(crate) trait Volume {
    /// What a directory is read as.
    type Node: Clone;
    /// The family's deleted entry.
    type Entry: DeletedEntry;
    /// The family's own failure.
    type Error;

    /// How many clusters the volume has.
    fn cluster_count(&self) -> u32;

    /// The most deleted entries one listing or one walk holds.
    fn deleted_cap(&self) -> usize;

    /// The root directory.
    fn root_directory(&self) -> Self::Node;

    /// Hand `visit` the path and node of every live name, a directory before what it holds.
    fn each_live(&mut self, visit: &mut dyn FnMut(&[u8], &Self::Node)) -> Result<(), Self::Error>;

    /// Whether `node` is a directory.
    fn is_directory(node: &Self::Node) -> bool;

    /// The first cluster `node` names.
    fn begins_at(node: &Self::Node) -> Option<u32>;

    /// The clusters `entry` names.
    fn run(entry: &Self::Entry) -> Option<DeletedRun>;

    /// Whether `entry` is a directory's.
    fn names_directory(entry: &Self::Entry) -> bool;

    /// What `entry`, a directory's whose run is `run`, is read as.
    fn directory_of(&self, entry: &Self::Entry, run: DeletedRun) -> Self::Node;

    /// The deleted entries of the directory `node` onto `found`. `own` is the first cluster of
    /// a deleted directory, and [`None`] for a live one. `path` is the directory's, empty for the
    /// root, for what is said of it.
    fn list_deleted(
        &mut self,
        node: &Self::Node,
        path: Option<&[u8]>,
        own: Option<u32>,
        found: &mut Found<Self::Entry>,
    ) -> Result<Listed, Self::Error>;
}

/// What the read of one directory's deleted entries came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Listed {
    /// Whether the storage was read as a directory's.
    pub(crate) read: bool,
    /// Whether the directory may go on past what was read.
    pub(crate) cut: bool,
}

/// What a listing of deleted entries gathers, and what it keeps from one directory to the next.
pub(crate) struct Found<E> {
    /// The entries of the directory being read.
    pub(crate) entries: Vec<E>,
    /// How many more entries the listing may hold.
    room: usize,
    /// The clusters read as directory storage.
    pub(crate) read: ClusterSet,
    /// Which of the volume's clusters are free.
    pub(crate) free: FreeCounts,
    /// How many entries had a name no directory can hold.
    pub(crate) unlisted: u64,
}

impl<E> Found<E> {
    /// Nothing yet, for a listing of at most `cap` entries of a volume of `clusters` clusters.
    pub(crate) fn new(clusters: u32, cap: usize) -> Self {
        Self {
            entries: Vec::new(),
            room: cap,
            read: ClusterSet::new(clusters),
            free: FreeCounts::new(clusters),
            unlisted: 0,
        }
    }

    /// Take `entry`, or count it where its name is none a directory can hold, answering whether
    /// there was room for it.
    pub(crate) fn take(&mut self, entry: Option<E>) -> bool {
        let Some(entry) = entry else {
            self.unlisted += 1;
            return true;
        };
        let held = self.room > 0;
        if held {
            self.room -= 1;
            self.entries.push(entry);
        }
        held
    }
}

/// The directory each name of a depth-first walk of the live tree is in, by its index among the
/// directories in the order the walk reaches them.
struct Holding(Vec<(usize, usize)>);

impl Holding {
    /// The root, whose path is empty and which is the first directory.
    fn root() -> Self {
        Self(vec![(0, 0)])
    }

    /// The directory holding the name at `path`: the one above it on the way down from the root,
    /// whose path is as long as what is in front of the name's last separator.
    fn holder(&mut self, path: &[u8]) -> (usize, usize) {
        let len = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        while self.0.len() > 1 && self.0.last().is_some_and(|&(held, _)| held != len) {
            self.0.pop();
        }
        (self.0.last().map_or(0, |&(_, index)| index), len)
    }

    /// The walk reached a directory at `path`, the one at `index`, and what it holds comes next.
    fn enter(&mut self, path: &[u8], index: usize) {
        self.0.push((path.len(), index));
    }
}

/// Every deleted entry of `volume`: those of its live directories, and those of each deleted
/// directory among them.
///
/// The deleted directories are read a level at a time, each level being the ones the level
/// before it listed, so every entry of a level that names one cluster is known before the
/// cluster is read. The longest run any of them records is what is read, since a directory grows
/// and each of its names keeps the length it had. The last of them is the one it is listed under.
/// A cluster is read as directory storage once, and a path longer than [`MAX_PATH`] is not
/// descended into, so the walk ends however the entries name each other.
pub(crate) fn walk<V: Volume>(volume: &mut V) -> Result<DeletedWalk<V::Node, V::Entry>, V::Error> {
    let mut out = DeletedWalk {
        directories: vec![DeletedDirectory {
            parent: None,
            name: Vec::new(),
            node: volume.root_directory(),
            entry: None,
            cut: false,
            path_len: 0,
        }],
        entries: Vec::new(),
        live: Vec::new(),
        unlisted: 0,
    };
    let directories = &mut out.directories;
    let mut holding = Holding::root();
    volume.each_live(&mut |path, node| {
        let (parent, len) = holding.holder(path);
        if V::is_directory(node) {
            holding.enter(path, directories.len());
            directories.push(DeletedDirectory {
                parent: Some(parent),
                name: path[len + 1..].to_vec(),
                node: node.clone(),
                entry: None,
                cut: false,
                path_len: path.len(),
            });
        }
    })?;

    let mut found = Found::new(volume.cluster_count(), volume.deleted_cap());
    for at in 0..out.directories.len() {
        let node = out.directories[at].node.clone();
        let path = out.directory_path(at);
        volume.list_deleted(&node, Some(&path), None, &mut found)?;
        out.gather(at, &mut found);
    }

    // The directory each cluster was read as, or why none was read there.
    let mut read_as: HashMap<u32, Result<usize, DeletedUnread>> = HashMap::new();
    let mut level = 0..out.entries.len();
    while !level.is_empty() {
        // For each cluster, the entry of this level its directory is listed under, and the one
        // recording the longest run.
        let mut named: HashMap<u32, (usize, usize, DeletedRun)> = HashMap::new();
        for at in level.clone() {
            let walked = &mut out.entries[at];
            if !V::names_directory(&walked.entry) {
                continue;
            }
            let len = out.directories[walked.directory].path_len + 1 + walked.entry.name().len();
            let run = match V::run(&walked.entry) {
                None => Err(DeletedUnread::NoCluster),
                Some(run) if !run.is_free() => Err(DeletedUnread::NotFree),
                Some(_) if len > MAX_PATH => Err(DeletedUnread::PathTooLong),
                Some(run) => Ok(run),
            };
            match run {
                Err(why) => walked.unread = Some(why),
                Ok(run) if read_as.contains_key(&run.first) => {}
                Ok(run) => {
                    named
                        .entry(run.first)
                        .and_modify(|(last, longest, held)| {
                            *last = at;
                            if run.clusters > held.clusters {
                                (*longest, *held) = (at, run);
                            }
                        })
                        .or_insert((at, at, run));
                }
            }
        }
        let mut under: Vec<(usize, usize, DeletedRun)> = named.into_values().collect();
        under.sort_unstable_by_key(|&(last, ..)| last);
        for (at, longest, run) in under {
            let first = run.first;
            if found.read.contains(first) {
                read_as.insert(first, Err(DeletedUnread::PartOfAnother));
                continue;
            }
            let node = volume.directory_of(&out.entries[longest].entry, run);
            let path = out.path(at);
            let listed = volume.list_deleted(&node, Some(&path), Some(first), &mut found)?;
            if !listed.read {
                read_as.insert(first, Err(DeletedUnread::NoDirectory));
                continue;
            }
            let walked = &out.entries[at];
            let index = out.directories.len();
            let name = walked.entry.name().to_vec();
            out.directories.push(DeletedDirectory {
                parent: Some(walked.directory),
                path_len: out.directories[walked.directory].path_len + 1 + name.len(),
                name,
                node,
                entry: Some(at),
                cut: listed.cut,
            });
            read_as.insert(first, Ok(index));
            out.gather(index, &mut found);
        }
        level = level.end..out.entries.len();
    }
    out.unlisted = found.unlisted;
    for walked in &mut out.entries {
        if !V::names_directory(&walked.entry) {
            continue;
        }
        // An entry that was not read for a reason of its own is another name of a directory all
        // the same where one of the others was.
        match V::run(&walked.entry).and_then(|run| read_as.get(&run.first)) {
            Some(&Ok(directory)) => {
                walked.contents = Some(directory);
                walked.unread = None;
            }
            Some(&Err(why)) => walked.unread = walked.unread.or(Some(why)),
            None => {}
        }
    }
    out.name_shared::<V>();
    out.name_live(volume)?;
    Ok(out)
}

impl<N, E: DeletedEntry> DeletedWalk<N, E> {
    /// Move what `found` holds of the directory at `directory` in among the entries.
    fn gather(&mut self, directory: usize, found: &mut Found<E>) {
        self.entries
            .extend(found.entries.drain(..).map(|entry| DeletedWalkEntry {
                entry,
                directory,
                contents: None,
                unread: None,
                shared: None,
                live: None,
            }));
    }

    /// Name, for each entry with a run, another whose run holds one of its clusters.
    fn name_shared<V: Volume<Node = N, Entry = E>>(&mut self) {
        let mut runs: Vec<(u64, u64, usize)> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(at, walked)| {
                let run = V::run(&walked.entry)?;
                let first = u64::from(run.first);
                Some((first, first + u64::from(run.clusters), at))
            })
            .collect();
        runs.sort_unstable();
        // In the order they begin, a run meets one before it where the furthest any of those
        // reaches is past its beginning, and one after it where the next begins before its end.
        let mut furthest: Option<(u64, usize)> = None;
        for (place, &(first, end, at)) in runs.iter().enumerate() {
            self.entries[at].shared = match (furthest, runs.get(place + 1)) {
                (Some((reached, before)), _) if reached > first => Some(before),
                (_, Some(&(next, _, after))) if next < end => Some(after),
                _ => None,
            };
            if furthest.is_none_or(|(reached, _)| end > reached) {
                furthest = Some((end, at));
            }
        }
    }

    /// Name, for each entry whose run is not free, the live file or directory that begins where
    /// the run does. The live tree is walked again for it, and only where there is such an
    /// entry, so what is held is the names that answer.
    fn name_live<V>(&mut self, volume: &mut V) -> Result<(), V::Error>
    where
        V: Volume<Node = N, Entry = E>,
    {
        let mut begun: HashMap<u32, Option<usize>> = self
            .entries
            .iter()
            .filter_map(|walked| V::run(&walked.entry))
            .filter(|run| !run.is_free())
            .map(|run| (run.first, None))
            .collect();
        if begun.is_empty() {
            return Ok(());
        }
        let live = &mut self.live;
        let mut holding = Holding::root();
        // The walk is the one the live directories were numbered by, so its order is theirs.
        let mut directories = 1usize;
        volume.each_live(&mut |path, node| {
            let (parent, len) = holding.holder(path);
            if V::is_directory(node) {
                holding.enter(path, directories);
                directories += 1;
            }
            if let Some(first) = V::begins_at(node)
                && let Some(named @ None) = begun.get_mut(&first)
            {
                *named = Some(live.len());
                live.push((parent, path[len + 1..].to_vec()));
            }
        })?;
        for walked in &mut self.entries {
            walked.live = V::run(&walked.entry)
                .and_then(|run| begun.get(&run.first).copied())
                .flatten();
        }
        Ok(())
    }
}

/// The clusters one page of [`FreeCounts`] answers for.
const PAGE: u64 = 4096;

/// The pages summed together, so a run across a whole volume adds few numbers.
const PAGES_SUMMED: u64 = 512;

/// The most pages held a bit to a cluster at once, which come to 8 MiB.
const PAGES_HELD: usize = 8192;

/// What is known of one page's clusters, a bit for each.
struct Page {
    free: [u64; PAGE as usize / 64],
    known: [u64; PAGE as usize / 64],
}

impl Page {
    /// How many of the clusters `from..to` of the page are free, or [`None`] where one of them
    /// is not known.
    fn free(&self, from: u64, to: u64) -> Option<u32> {
        let mut free = 0;
        let mut at = from;
        while at < to {
            let word = (at / 64) as usize;
            let end = to.min((at / 64 + 1) * 64);
            let bits = u64::MAX >> (64 - (end - at)) << (at % 64);
            if self.known[word] & bits != bits {
                return None;
            }
            free += (self.free[word] & bits).count_ones();
            at = end;
        }
        Some(free)
    }
}

/// What a finding ends on where the volume's account of what is free lies in bytes the reader was
/// told are bad.
pub(crate) const FREE_IN_DOUBT: &str =
    ", so whether the clusters of a deleted file are free is in doubt";

/// How many clusters of a run are free, each cluster's state asked of the volume about once
/// however many runs hold it.
///
/// A page of clusters is read whole, its count kept, and its bits kept while there is room. So
/// a run costs the pages at its two ends and a sum over the counts between them.
pub(crate) struct FreeCounts {
    clusters: u64,
    /// How many clusters of each page read are free, [`None`] inside where one is not known.
    counts: HashMap<u64, Option<u32>>,
    /// The same of each span of [`PAGES_SUMMED`] pages.
    sums: HashMap<u64, Option<u32>>,
    pages: HashMap<u64, Box<Page>>,
}

impl FreeCounts {
    fn new(clusters: u32) -> Self {
        Self {
            clusters: u64::from(clusters),
            counts: HashMap::new(),
            sums: HashMap::new(),
            pages: HashMap::new(),
        }
    }

    /// How many of the `clusters` clusters from `first` are free, or [`None`] where the state
    /// of one is not known. The run is one the volume holds.
    ///
    /// `state` answers whether a cluster is free, or [`None`] where that cannot be read, which
    /// is then taken to hold of every later cluster of the same page.
    pub(crate) fn of_run<E>(
        &mut self,
        first: u32,
        clusters: u32,
        mut state: impl FnMut(u32) -> Result<Option<bool>, E>,
    ) -> Result<Option<u32>, E> {
        const SPAN: u64 = PAGE * PAGES_SUMMED;
        let mut at = u64::from(first - FIRST_CLUSTER);
        let end = at + u64::from(clusters);
        let mut free = 0;
        while at < end {
            let (next, held) = if at.is_multiple_of(SPAN) && end - at >= SPAN {
                (at + SPAN, self.span(at / SPAN, &mut state)?)
            } else if at.is_multiple_of(PAGE) && end - at >= PAGE {
                (at + PAGE, self.whole(at / PAGE, &mut state)?)
            } else {
                let page = at / PAGE;
                let next = end.min((page + 1) * PAGE);
                let base = page * PAGE;
                let held = self.page(page, &mut state)?.free(at - base, next - base);
                (next, held)
            };
            let Some(held) = held else {
                return Ok(None);
            };
            free += held;
            at = next;
        }
        Ok(Some(free))
    }

    /// The free clusters of the span at `index`, every page of which the volume holds whole.
    fn span<E>(
        &mut self,
        index: u64,
        state: &mut impl FnMut(u32) -> Result<Option<bool>, E>,
    ) -> Result<Option<u32>, E> {
        if let Some(&sum) = self.sums.get(&index) {
            return Ok(sum);
        }
        let mut sum = Some(0);
        for page in index * PAGES_SUMMED..(index + 1) * PAGES_SUMMED {
            let held = self.whole(page, state)?;
            sum = sum.zip(held).map(|(sum, held)| sum + held);
            if sum.is_none() {
                break;
            }
        }
        self.sums.insert(index, sum);
        Ok(sum)
    }

    /// The free clusters of the page at `index`, which the volume holds whole.
    fn whole<E>(
        &mut self,
        index: u64,
        state: &mut impl FnMut(u32) -> Result<Option<bool>, E>,
    ) -> Result<Option<u32>, E> {
        if let Some(&count) = self.counts.get(&index) {
            return Ok(count);
        }
        let count = self.page(index, state)?.free(0, PAGE);
        self.counts.insert(index, count);
        Ok(count)
    }

    /// The page at `index`, read where it is not held.
    fn page<E>(
        &mut self,
        index: u64,
        state: &mut impl FnMut(u32) -> Result<Option<bool>, E>,
    ) -> Result<&Page, E> {
        if !self.pages.contains_key(&index) {
            let mut page = Box::new(Page {
                free: [0; PAGE as usize / 64],
                known: [0; PAGE as usize / 64],
            });
            let base = index * PAGE;
            for within in 0..PAGE.min(self.clusters - base) {
                // A cluster the volume has, so its number is a `u32`.
                let Some(free) = state(FIRST_CLUSTER + (base + within) as u32)? else {
                    break;
                };
                let (word, bit) = ((within / 64) as usize, within % 64);
                page.known[word] |= 1 << bit;
                page.free[word] |= u64::from(free) << bit;
            }
            if self.pages.len() == PAGES_HELD {
                self.pages.clear();
            }
            self.pages.insert(index, page);
        }
        Ok(&self.pages[&index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    #[test]
    fn a_run_is_counted_as_its_clusters_are_one_by_one() {
        // Runs beginning, ending and crossing at every kind of boundary the counts are kept at,
        // on a volume whose last page and last span are short.
        let clusters = (PAGE * PAGES_SUMMED * 2 + PAGE * 3 + 77) as u32;
        let free = |cluster: u32| cluster.wrapping_mul(0x9E37_79B9) >> 30 != 0;
        let mut sum = vec![0u32];
        for index in 0..clusters {
            sum.push(sum[index as usize] + u32::from(free(index + FIRST_CLUSTER)));
        }
        let mut counts = FreeCounts::new(clusters);
        let (page, span) = (PAGE as u32, (PAGE * PAGES_SUMMED) as u32);
        let edges = [
            0,
            1,
            63,
            64,
            page - 1,
            page,
            page + 5,
            span - 1,
            span,
            span + page + 1,
            2 * span,
            2 * span + 3 * page,
            clusters - 1,
            clusters,
        ];
        let mut asked = 0u64;
        for &from in &edges {
            for &to in edges.iter().filter(|&&to| to > from) {
                let held = counts
                    .of_run(from + FIRST_CLUSTER, to - from, |cluster| {
                        asked += 1;
                        Ok::<_, Infallible>(Some(free(cluster)))
                    })
                    .unwrap();
                assert_eq!(
                    held,
                    Some(sum[to as usize] - sum[from as usize]),
                    "{from}..{to}"
                );
            }
        }
        assert_eq!(asked, u64::from(clusters), "each cluster is asked of once");
    }

    #[test]
    fn a_run_holding_a_cluster_that_cannot_be_read_has_no_count() {
        // The page's clusters before the one that does not read are known, and a run of them
        // alone is counted.
        let mut counts = FreeCounts::new(3 * PAGE as u32);
        let bad = PAGE as u32 + 100;
        let mut of = |from: u32, clusters: u32| {
            counts
                .of_run(from + FIRST_CLUSTER, clusters, |cluster| {
                    Ok::<_, Infallible>((cluster != bad + FIRST_CLUSTER).then_some(true))
                })
                .unwrap()
        };
        assert_eq!(of(0, bad), Some(bad));
        assert_eq!(of(0, bad + 1), None);
        assert_eq!(of(PAGE as u32, PAGE as u32), None);
        assert_eq!(of(2 * PAGE as u32, PAGE as u32), Some(PAGE as u32));
    }

    #[test]
    fn a_name_is_in_the_directory_its_path_is_below() {
        let mut holding = Holding::root();
        let mut directories = 1;
        // Directories end in a separator here.
        for (path, want) in [
            ("/a/", 0),
            ("/a/b/", 1),
            ("/a/b/f", 2),
            ("/a/c", 1),
            ("/bb/", 0),
            ("/bb/c", 3),
            ("/d", 0),
        ] {
            let name = path.trim_end_matches('/').as_bytes();
            assert_eq!(holding.holder(name).0, want, "{path}");
            if path.ends_with('/') {
                holding.enter(name, directories);
                directories += 1;
            }
        }
    }
}
