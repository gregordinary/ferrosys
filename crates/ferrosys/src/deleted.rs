//! The clusters a deleted FAT or exFAT entry names and how many of them are free now, and the
//! walk that reaches every deleted entry of a volume.
//!
//! A value type the two families' readers build, and a traversal they drive. Pure: what reads
//! a directory is the family's, handed in.

use crate::cluster_set::ClusterSet;
use crate::policy::MAX_PATH;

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
    /// on FAT, in the allocation bitmap on exFAT. Fewer than [`clusters`](Self::clusters) is a
    /// run allocated again in part or whole, which holds there whatever was written since.
    pub free: u32,
}

impl DeletedRun {
    /// Whether every cluster of the run is free, so nothing allocated since holds any of it.
    #[must_use]
    pub const fn is_free(&self) -> bool {
        self.free == self.clusters
    }
}

/// A directory a deleted walk reads: where it is, what it is, and, for one that is itself
/// deleted, the first cluster of its run.
pub(crate) struct Dir<N> {
    pub(crate) path: Vec<u8>,
    pub(crate) node: N,
    pub(crate) deleted: Option<u32>,
}

/// One deleted entry a family's `walk_deleted` reached: its path, the entry, and the deleted
/// directory it was found in.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct DeletedWalkEntry<E> {
    /// Absolute path from the volume root, `/`-joined and beginning with `/`: the path of the
    /// directory the entry was found in, and its name.
    pub path: Vec<u8>,
    /// The entry, as the family describes one.
    pub entry: E,
    /// The first cluster of the deleted directory the entry was found in, or `None` where it was
    /// found in a live one. A walk reads a deleted directory once by its first cluster, so this
    /// names one directory however many deleted entries share its name: the first before this
    /// one, in walk order, that is a directory whose free run begins there.
    pub deleted_directory: Option<u32>,
}

/// Every deleted entry below `live`, the directories a walk of the live tree reached, root
/// first.
///
/// Each live directory's deleted entries come in the order `read` gives them, and after them
/// those of each deleted directory among them, depth first, before the next live directory's.
/// `read` lists one directory's deleted entries, at most the room it is handed, and answers
/// `None` for a deleted directory that its run does not show to be one. `below` is what a
/// deleted directory among the entries is read as, beside its run's first cluster, or `None`
/// for an entry that is not read: a file, or a directory whose run is not free. A first cluster
/// is read once whichever entries name it, and a path longer than [`MAX_PATH`] is not
/// descended into, so the walk ends however the deleted entries name each other.
///
/// `clusters` is the volume's cluster count, which numbers what a first cluster may be, and
/// `cap` the most entries the walk holds in all.
pub(crate) fn walk<N, D, E>(
    live: Vec<Dir<N>>,
    clusters: u32,
    cap: usize,
    mut read: impl FnMut(&Dir<N>, usize) -> Result<Option<Vec<D>>, E>,
    name: impl Fn(&D) -> &[u8],
    below: impl Fn(&D) -> Option<(N, u32)>,
) -> Result<Vec<DeletedWalkEntry<D>>, E> {
    let mut out = Vec::new();
    let mut descended = ClusterSet::new(clusters);
    let mut stack: Vec<Dir<N>> = live.into_iter().rev().collect();
    while let Some(dir) = stack.pop() {
        let Some(found) = read(&dir, cap.saturating_sub(out.len()))? else {
            continue;
        };
        let mut deeper = Vec::new();
        for entry in found {
            let name = name(&entry);
            let mut path = Vec::with_capacity(dir.path.len() + 1 + name.len());
            path.extend_from_slice(&dir.path);
            path.push(b'/');
            path.extend_from_slice(name);
            if path.len() <= MAX_PATH
                && let Some((node, first)) = below(&entry)
                && descended.insert(first)
            {
                deeper.push(Dir {
                    path: path.clone(),
                    node,
                    deleted: Some(first),
                });
            }
            out.push(DeletedWalkEntry {
                path,
                entry,
                deleted_directory: dir.deleted,
            });
        }
        stack.extend(deeper.into_iter().rev());
    }
    Ok(out)
}
