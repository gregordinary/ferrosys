//! Which clusters a read has been to, for the two families that number a volume's storage in
//! clusters.
//!
//! FAT and exFAT number clusters from 2 and both follow chains an image supplies, so both have
//! to know when a chain returns to a cluster it has already been to. The domain is one, a
//! cluster number of one volume, and [`ClusterSet`] is the one answer to every question over
//! it: the chain a directory follows, the chain an exFAT root's length is measured from, the
//! directories a scan has descended into, and the clusters a scan has claimed. A second
//! structure over the same numbers would be a second answer to keep in step.

use std::collections::HashMap;

/// The number both formats give a volume's first cluster.
const FIRST_CLUSTER: u32 = 2;

/// The 64-cluster words one page holds, and the clusters they come to.
const PAGE_WORDS: usize = 64;
const PAGE_CLUSTERS: u32 = 64 * PAGE_WORDS as u32;

/// A set over a volume's clusters, one bit each, kept a page of 4,096 clusters at a time and
/// only for the pages holding a member.
///
/// It costs what is in it: a directory of one cluster is one page of 512 bytes, whatever the
/// volume holds, where a bit for every cluster would be 32 MiB for each directory read on the
/// largest FAT32 volume and 512 MiB on the largest exFAT one. A set holding every cluster of a
/// volume is one bit per cluster and a thirtieth again for finding the pages. The count it is
/// bounded by is the one the volume records, which each family's geometry has held to what the
/// format addresses. The source may hold fewer, and a set costs no more for that: a read adds
/// the clusters it reaches.
pub(crate) struct ClusterSet {
    /// The set's pages, by index: page `p` holds clusters `4096 * p` to `4096 * p + 4095`.
    pages: HashMap<u32, Box<[u64; PAGE_WORDS]>>,
    clusters: u32,
}

impl ClusterSet {
    /// An empty set over a volume of `clusters` clusters.
    pub(crate) fn new(clusters: u32) -> Self {
        Self {
            pages: HashMap::new(),
            clusters,
        }
    }

    /// The page, the word of it and the bit of that word `cluster` is, or [`None`] where the
    /// volume has no such cluster.
    fn place(&self, cluster: u32) -> Option<(u32, usize, u64)> {
        let held = cluster
            .checked_sub(FIRST_CLUSTER)
            .is_some_and(|index| index < self.clusters);
        let within = cluster % PAGE_CLUSTERS;
        held.then_some((
            cluster / PAGE_CLUSTERS,
            within as usize / 64,
            1 << (within % 64),
        ))
    }

    /// Add `cluster`, answering whether it was not already there. A number the volume has no
    /// cluster for is never held, and so is never already there.
    pub(crate) fn insert(&mut self, cluster: u32) -> bool {
        let Some((page, word, bit)) = self.place(cluster) else {
            return true;
        };
        let page = self
            .pages
            .entry(page)
            .or_insert_with(|| Box::new([0; PAGE_WORDS]));
        let was = page[word] & bit != 0;
        page[word] |= bit;
        !was
    }

    /// Whether `cluster` was added.
    pub(crate) fn contains(&self, cluster: u32) -> bool {
        self.place(cluster).is_some_and(|(page, word, bit)| {
            self.pages
                .get(&page)
                .is_some_and(|page| page[word] & bit != 0)
        })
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
pub(crate) struct ChainCursor {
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
    pub(crate) fn seek<E>(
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
    fn a_set_holds_what_was_added_and_answers_whether_it_was_new() {
        // Both ends of the numbering, and both sides of every word and page boundary near
        // them, against a set of the standard library's.
        let clusters = 3 * PAGE_CLUSTERS + 7;
        let last = clusters + FIRST_CLUSTER - 1;
        let mut set = ClusterSet::new(clusters);
        let mut want = std::collections::BTreeSet::new();
        let edges = [
            2,
            3,
            63,
            64,
            65,
            4095,
            4096,
            4097,
            8191,
            8192,
            last - 1,
            last,
        ];
        for cluster in edges.into_iter().chain(edges) {
            assert_eq!(set.insert(cluster), want.insert(cluster), "{cluster}");
        }
        for cluster in 0..clusters + 100 {
            assert_eq!(set.contains(cluster), want.contains(&cluster), "{cluster}");
        }
    }

    #[test]
    fn a_number_the_volume_has_no_cluster_for_is_never_held() {
        let mut set = ClusterSet::new(10);
        for cluster in [0, 1, 12, 4096, u32::MAX] {
            assert!(set.insert(cluster), "{cluster}");
            assert!(set.insert(cluster), "{cluster}, again");
            assert!(!set.contains(cluster), "{cluster}");
        }
        assert!(set.pages.is_empty());
        let mut none = ClusterSet::new(0);
        assert!(none.insert(2) && none.insert(2) && !none.contains(2));
    }

    #[test]
    fn a_set_costs_what_is_in_it_rather_than_what_the_volume_holds() {
        let mut set = ClusterSet::new(u32::MAX - 12);
        assert_eq!(set.pages.len(), 0);
        for cluster in [2, 3, 4095, u32::MAX - 11] {
            assert!(set.insert(cluster));
        }
        assert_eq!(set.pages.len(), 2);
        assert!(set.contains(u32::MAX - 11) && !set.contains(u32::MAX - 12));
    }
}
