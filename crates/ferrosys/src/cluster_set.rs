//! Which clusters a read has been to, for the two families that number a volume's storage in
//! clusters.
//!
//! FAT and exFAT number clusters from 2 and both follow chains an image supplies, so both have
//! to know when a chain returns to a cluster it has already been to. The domain is one, a
//! cluster number of one volume, and [`ClusterSet`] is the one answer to every question over
//! it: the chain a directory follows, the chain an exFAT root's length is measured from, the
//! directories a scan has descended into, and the clusters a scan has claimed. A second
//! structure over the same numbers would be a second answer to keep in step.

use crate::bad_ranges::BadRange;
use crate::number_set::NumberSet;

/// The number both formats give a volume's first cluster.
const FIRST_CLUSTER: u32 = 2;

/// A set over a volume's clusters.
///
/// It costs what is in it, as a [`NumberSet`] does: a directory of one cluster is 512 bytes,
/// whatever the volume holds, where a bit for every cluster would be 32 MiB for each directory
/// read on the largest FAT32 volume and 512 MiB on the largest exFAT one. The count it is
/// bounded by is the one the volume records, which each family's geometry has held to what the
/// format addresses. The source may hold fewer, and a set costs no more for that: a read adds
/// the clusters it reaches.
pub(crate) struct ClusterSet {
    held: NumberSet,
    clusters: u32,
}

impl ClusterSet {
    /// An empty set over a volume of `clusters` clusters.
    pub(crate) fn new(clusters: u32) -> Self {
        Self {
            held: NumberSet::new(),
            clusters,
        }
    }

    /// Whether the volume has a cluster numbered `cluster`.
    fn has(&self, cluster: u32) -> bool {
        cluster
            .checked_sub(FIRST_CLUSTER)
            .is_some_and(|index| index < self.clusters)
    }

    /// Add `cluster`, answering whether it was not already there. A number the volume has no
    /// cluster for is never held, and so is never already there.
    pub(crate) fn insert(&mut self, cluster: u32) -> bool {
        !self.has(cluster) || self.held.insert(cluster)
    }

    /// Whether `cluster` was added.
    pub(crate) fn contains(&self, cluster: u32) -> bool {
        self.held.contains(cluster)
    }
}

/// How far a read following one chain in order has got: the cluster at one index of the chain
/// beginning at `start`, and every cluster the chain held on the way there.
///
/// A file is read in order, so keeping the place makes reading one cost one pass over its
/// chain, where finding each cluster from the start would cost one pass per read. What it has
/// been to is kept because a chain an image supplies may return to a cluster, and a length the
/// image also supplies may be long enough to follow it round: the first cluster met twice is
/// where the chain stops being one.
struct ChainCursor {
    start: u32,
    index: u64,
    cluster: u32,
    seen: ClusterSet,
}

impl ChainCursor {
    /// The first cluster of the chain beginning at `start`, on a volume of `clusters`.
    fn at_start(start: u32, clusters: u32) -> Self {
        let mut seen = ClusterSet::new(clusters);
        seen.insert(start);
        Self {
            start,
            index: 0,
            cluster: start,
            seen,
        }
    }

    /// Whether this is a place in the chain beginning at `start`, at or before `index`, so a
    /// read wanting that index goes on from here.
    fn leads_to(&self, start: u32, index: u64) -> bool {
        self.start == start && self.index <= index
    }

    /// Step to `next`, the cluster the table gives after this one, answering whether the chain
    /// had not been there. Where it had, the cursor stays where it was.
    fn step(&mut self, next: u32) -> bool {
        if !self.seen.insert(next) {
            return false;
        }
        self.cluster = next;
        self.index += 1;
        true
    }

    /// Find the cluster at `index` of the chain beginning at `start`, on a volume of
    /// `clusters`, asking `next` for the cluster the table gives after one.
    ///
    /// `place` is where the last such read stopped, which this goes on from where it leads to
    /// `index` and replaces where it does not, and it is left holding where this read stopped.
    ///
    /// # Errors
    ///
    /// Whatever `next` returns, in which case `place` is left empty.
    fn seek<E>(
        place: &mut Option<Self>,
        start: u32,
        index: u64,
        clusters: u32,
        mut next: impl FnMut(u32) -> Result<Option<u32>, E>,
    ) -> Result<Sought, E> {
        let mut cursor = match place.take() {
            Some(cursor) if cursor.leads_to(start, index) => cursor,
            _ => Self::at_start(start, clusters),
        };
        let mut sought = Sought::At(cursor.cluster);
        while cursor.index < index {
            match next(cursor.cluster)? {
                Some(following) if cursor.step(following) => sought = Sought::At(following),
                Some(_) => {
                    sought = Sought::Repeats;
                    break;
                }
                None => {
                    sought = Sought::Ended;
                    break;
                }
            }
        }
        *place = Some(cursor);
        Ok(sought)
    }
}

/// Where a read following one chain in order has got, and the listed bytes it was followed through.
#[derive(Default)]
pub(crate) struct ChainPlace {
    cursor: Option<ChainCursor>,
    /// The listed bytes the chain was followed through to where the cursor is, or to the fault
    /// that ended it: the first of each word the list gives. Every cluster past them is one the
    /// chain may not name.
    pub(crate) doubts: Vec<BadRange>,
}

impl ChainPlace {
    /// [`ChainCursor::seek`] from this place, `next` adding to the doubts it is handed those the
    /// link it follows gives. Those kept are dropped where the chain is followed from its start.
    pub(crate) fn seek<E>(
        &mut self,
        start: u32,
        index: u64,
        clusters: u32,
        mut next: impl FnMut(u32, &mut Vec<BadRange>) -> Result<Option<u32>, E>,
    ) -> Result<Sought, E> {
        let goes_on = self
            .cursor
            .as_ref()
            .is_some_and(|at| at.leads_to(start, index));
        if !goes_on {
            self.doubts.clear();
        }
        let doubts = &mut self.doubts;
        ChainCursor::seek(&mut self.cursor, start, index, clusters, |cluster| {
            next(cluster, doubts)
        })
    }
}

/// What following a chain to an index found.
pub(crate) enum Sought {
    /// The cluster at the index.
    At(u32),
    /// The chain ends before the index.
    Ended,
    /// The chain returns to a cluster it held before reaching the index, so it has no end
    /// and a read following it would go round.
    Repeats,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_steps_along_a_chain_and_stops_where_it_returns() {
        let mut cursor = ChainCursor::at_start(5, 100);
        assert!(cursor.leads_to(5, 0) && cursor.leads_to(5, 9));
        assert!(!cursor.leads_to(6, 0), "another chain");
        for next in [9, 3, 70] {
            assert!(cursor.step(next));
        }
        assert_eq!((cursor.index, cursor.cluster), (3, 70));
        assert!(!cursor.leads_to(5, 2), "an index behind it");
        // Back to a cluster it held, the first included: refused, and the place is kept.
        for held in [9, 5, 70] {
            assert!(!cursor.step(held), "{held}");
        }
        assert_eq!((cursor.index, cursor.cluster), (3, 70));
    }

    #[test]
    fn seeking_goes_on_from_the_last_place_and_names_a_chain_that_returns() {
        // 5 -> 9 -> 3 -> 70 -> end, and a second chain 20 -> 21 -> 20.
        let table = |cluster: u32| -> Result<Option<u32>, ()> {
            Ok(match cluster {
                5 => Some(9),
                9 => Some(3),
                3 => Some(70),
                20 => Some(21),
                21 => Some(20),
                _ => None,
            })
        };
        let asked = std::cell::Cell::new(0u32);
        let counted = |cluster| {
            asked.set(asked.get() + 1);
            table(cluster)
        };
        let mut place = None;
        let at = |place: &mut Option<ChainCursor>, start, index| match ChainCursor::seek(
            place, start, index, 100, counted,
        )
        .expect("the table reads")
        {
            Sought::At(cluster) => Ok(Some(cluster)),
            Sought::Ended => Ok(None),
            Sought::Repeats => Err(()),
        };
        assert_eq!(at(&mut place, 5, 0), Ok(Some(5)));
        assert_eq!(at(&mut place, 5, 2), Ok(Some(3)));
        assert_eq!(asked.get(), 2);
        // In order, each further cluster is one question of the table.
        assert_eq!(at(&mut place, 5, 3), Ok(Some(70)));
        assert_eq!(asked.get(), 3);
        assert_eq!(at(&mut place, 5, 4), Ok(None));
        assert_eq!(at(&mut place, 5, 9), Ok(None));
        // Behind the place, the chain is followed from its start again.
        assert_eq!(at(&mut place, 5, 1), Ok(Some(9)));
        // A chain that returns is named at the index that would take a read round it,
        // whatever length asked for it.
        assert_eq!(at(&mut place, 20, 1), Ok(Some(21)));
        assert_eq!(at(&mut place, 20, 2), Err(()));
        assert_eq!(at(&mut place, 20, 1_000_000), Err(()));
    }

    #[test]
    fn a_place_keeps_the_doubts_of_the_chain_it_is_in() {
        // 5 -> 6 -> 7 -> 8, the link after 6 in listed bytes and the one after 8 at fault.
        let link = |cluster: u32, doubts: &mut Vec<BadRange>| {
            if cluster == 6 {
                doubts.push(BadRange {
                    offset: 24,
                    length: 4,
                    why: "failed".into(),
                });
            }
            if cluster == 8 {
                Err(())
            } else {
                Ok(Some(cluster + 1))
            }
        };
        let mut place = ChainPlace::default();
        let mut doubts_at = |start, index| {
            let read = place.seek(start, index, 100, link).is_ok();
            (read, place.doubts.len())
        };
        assert_eq!(doubts_at(5, 1), (true, 0));
        assert_eq!(doubts_at(5, 2), (true, 1));
        assert_eq!(doubts_at(5, 3), (true, 1), "on from there");
        assert_eq!(doubts_at(5, 4), (false, 1), "to the fault that ends it");
        assert_eq!(doubts_at(5, 3), (true, 1), "from the start again, once");
        assert_eq!(doubts_at(5, 1), (true, 0), "behind the link");
        assert_eq!(doubts_at(7, 1), (true, 0), "another chain");
    }

    #[test]
    fn a_set_holds_the_clusters_the_volume_has() {
        // Both ends of the numbering.
        let mut set = ClusterSet::new(u32::MAX - 12);
        for cluster in [2, 3, 4095, u32::MAX - 11] {
            assert!(set.insert(cluster), "{cluster}");
            assert!(!set.insert(cluster), "{cluster}, again");
            assert!(set.contains(cluster), "{cluster}");
        }
        assert!(!set.contains(u32::MAX - 12));
        assert_eq!(set.held.pages(), 2);
    }

    #[test]
    fn a_number_the_volume_has_no_cluster_for_is_never_held() {
        let mut set = ClusterSet::new(10);
        for cluster in [0, 1, 12, 4096, u32::MAX] {
            assert!(set.insert(cluster), "{cluster}");
            assert!(set.insert(cluster), "{cluster}, again");
            assert!(!set.contains(cluster), "{cluster}");
        }
        assert_eq!(set.held.pages(), 0);
        let mut none = ClusterSet::new(0);
        assert!(none.insert(2) && none.insert(2) && !none.contains(2));
    }
}
