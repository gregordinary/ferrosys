//! What the models of the two families that number a volume's storage in clusters have in common:
//! how a tree's files and directories are given clusters, and what a source's path is before it is
//! given any.
//!
//! What an entry records, how a name is held, and what each refusal says are the family's.

use core::fmt;

use crate::cluster_set::FIRST_CLUSTER;
use crate::source::LinkStep;

/// Which of an entry's times a range refusal is about, so the message names a field and not an
/// instant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TimeField {
    /// The modification time. An entry records it as its creation time too, where no birth time
    /// is stated.
    Modification,
    /// The access time, which a FAT entry records as a date.
    Access,
    /// The birth time, which the entry records as its creation time.
    Birth,
}

impl TimeField {
    /// The lowercase name of the field, for a message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TimeField::Modification => "modification time",
            TimeField::Access => "access time",
            TimeField::Birth => "birth time",
        }
    }
}

impl fmt::Display for TimeField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A run of consecutive clusters: everything one entry occupies.
///
/// Every file and directory this crate writes is one run. A formatter builds a fresh filesystem
/// in one pass with nothing to work around, so what an entry holds is a first cluster and a
/// count, which is what keeps a model's memory a function of its entries and lets an exFAT stream
/// declare its clusters consecutive.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct ClusterRun {
    /// The first cluster, or zero where the entry occupies none: an empty file, or the fixed root
    /// region of a FAT12 or FAT16 volume.
    pub(crate) first: u32,
    /// How many clusters there are.
    pub(crate) count: u32,
}

impl ClusterRun {
    /// Whether the run holds no clusters.
    pub(crate) const fn is_empty(self) -> bool {
        self.count == 0
    }
}

/// More clusters taken than a volume has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Full {
    /// How many the volume would have to have, as far as the tree was laid out.
    pub(crate) needed: u64,
    /// How many it has.
    pub(crate) available: u32,
}

/// Hands out a volume's clusters in ascending order and without gaps, so every run follows the
/// one before it.
#[derive(Debug)]
pub(crate) struct Allocator {
    next: u64,
    clusters: u32,
}

impl Allocator {
    /// The clusters from `first` on, of a volume with `clusters`.
    pub(crate) fn new(first: u32, clusters: u32) -> Self {
        Self {
            next: first.into(),
            clusters,
        }
    }

    /// The next `count` clusters.
    ///
    /// # Errors
    ///
    /// [`Full`] where the volume has not that many left.
    pub(crate) fn take(&mut self, count: u64) -> Result<ClusterRun, Full> {
        let first = self.next;
        self.next = first.saturating_add(count);
        if self.used() > u64::from(self.clusters) {
            return Err(Full {
                needed: self.used(),
                available: self.clusters,
            });
        }
        // Both within the volume's clusters, which are counted in 32 bits.
        Ok(ClusterRun {
            first: if count == 0 { 0 } else { first as u32 },
            count: count as u32,
        })
    }

    /// How many clusters are in use, those in front of the first handed out among them.
    pub(crate) fn used(&self) -> u64 {
        self.next - u64::from(FIRST_CLUSTER)
    }
}

/// What a path of a source is, decided before anything is placed. `S` is what the family counts a
/// file's length in.
///
/// A hard link may name a target that sorts after it, `/also` before `/bin`, so what every path
/// is has to be known before any of them is made an entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Class<S> {
    /// A directory.
    Dir,
    /// A regular file.
    File {
        /// Which of the model's contents it is, in the order the sorted entries run.
        content: usize,
        /// Its length, which the entry records.
        size: S,
    },
    /// A hard link, by the canonical key of what it names.
    Link(Vec<u8>),
    /// Something the format has no field for, which leaves no entry behind.
    Unrepresentable,
}

impl<S: Copy> Class<S> {
    /// What a hard link naming a path meets there, `class` being what that path is, or `None`
    /// where the source has no such path.
    pub(crate) fn met_by_a_link(class: Option<&Self>) -> LinkStep<(usize, S)> {
        match class {
            Some(Self::File { content, size }) => LinkStep::File((*content, *size)),
            Some(Self::Dir) => LinkStep::Directory,
            Some(Self::Unrepresentable) => LinkStep::Unrepresentable,
            Some(Self::Link(next)) => LinkStep::Link(next.clone()),
            None => LinkStep::Missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clusters_are_handed_out_in_order_and_to_the_last() {
        let mut allocator = Allocator::new(4, 10);
        let run = |first, count| Ok(ClusterRun { first, count });
        assert_eq!(allocator.used(), 2, "those in front of the first");
        assert_eq!(allocator.take(3), run(4, 3));
        assert_eq!(allocator.take(0), run(0, 0));
        // Ten clusters are numbered 2 to 11.
        assert_eq!(allocator.take(5), run(7, 5));
        assert_eq!(allocator.used(), 10);
        assert_eq!(allocator.take(0), run(0, 0));
        let full = Full {
            needed: 11,
            available: 10,
        };
        assert_eq!(allocator.take(1), Err(full));
        let full = Full {
            needed: u64::MAX - 2,
            available: 10,
        };
        assert_eq!(allocator.take(u64::MAX), Err(full));
    }
}
