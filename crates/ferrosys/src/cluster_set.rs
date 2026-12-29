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
pub(crate) const FIRST_CLUSTER: u32 = 2;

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

/// The clusters at the first indexes of a chain, as the runs of consecutive ones they make.
///
/// A file or a table a formatter lays down is one run, or few. The most an image can make of one
/// is a run per cluster.
#[derive(Default)]
pub(crate) struct ClusterRuns {
    /// The index the first cluster of each run is at, and that cluster.
    runs: Vec<(u64, u32)>,
    /// How many clusters the runs hold between them.
    held: u64,
}

impl ClusterRuns {
    /// How many clusters are held.
    pub(crate) const fn held(&self) -> u64 {
        self.held
    }

    /// Whether `cluster` is the one after the last held, and so adds no run.
    fn goes_on(&self, cluster: u32) -> bool {
        self.runs
            .last()
            .is_some_and(|&(at, first)| u64::from(first) + (self.held - at) == u64::from(cluster))
    }

    /// Hold `cluster` at the next index.
    pub(crate) fn push(&mut self, cluster: u32) {
        if !self.goes_on(cluster) {
            self.runs.push((self.held, cluster));
        }
        self.held += 1;
    }

    /// The cluster at `index`, or `None` where that many are not held.
    pub(crate) fn at(&self, index: u64) -> Option<u32> {
        if index >= self.held {
            return None;
        }
        let run = self.runs.partition_point(|&(at, _)| at <= index) - 1;
        let (at, first) = self.runs[run];
        // Within the run, so a cluster that was held.
        Some(first + (index - at) as u32)
    }

    /// Each run: the index its first cluster is at, that cluster, and the index past its last.
    #[cfg(feature = "exfat")]
    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, u32, u64)> + '_ {
        let ends = self.runs.iter().skip(1).map(|&(at, _)| at);
        let ends = ends.chain(std::iter::once(self.held));
        let runs = self.runs.iter().zip(ends);
        runs.map(|(&(at, first), end)| (at, first, end))
    }
}

/// The most runs of a chain a [`ChainCursor`] holds: a mebibyte of them. A file in more pieces
/// is read backward by following its chain from the start.
const MOST_RUNS: usize = if cfg!(test) { 8 } else { 1 << 16 };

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
    /// The clusters at the indexes up to `index`, or at the first of those where they are in more
    /// than [`MOST_RUNS`] runs.
    behind: ClusterRuns,
}

impl ChainCursor {
    /// The first cluster of the chain beginning at `start`, on a volume of `clusters`.
    fn at_start(start: u32, clusters: u32) -> Self {
        let mut seen = ClusterSet::new(clusters);
        seen.insert(start);
        let mut behind = ClusterRuns::default();
        behind.push(start);
        Self {
            start,
            index: 0,
            cluster: start,
            seen,
            behind,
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
        let is_next = self.behind.held() == self.index;
        if is_next && (self.behind.runs.len() < MOST_RUNS || self.behind.goes_on(next)) {
            self.behind.push(next);
        }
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
    /// Whatever `next` returns. `place` then holds the cluster `next` failed after, so a read
    /// further along the chain meets the same fault in one step rather than from the start.
    fn seek<E>(
        place: &mut Option<Self>,
        start: u32,
        index: u64,
        clusters: u32,
        mut next: impl FnMut(u32) -> Result<Option<u32>, E>,
    ) -> Result<Sought, E> {
        if !place.as_ref().is_some_and(|at| at.leads_to(start, index)) {
            *place = None;
        }
        let cursor = place.get_or_insert_with(|| Self::at_start(start, clusters));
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
    /// link it follows gives. A cluster behind the place is answered from what the way there held,
    /// and the place stays, where that way has no doubt: with one, how much of it leads to the
    /// cluster is for the links to say, and the chain is followed from its start.
    ///
    /// Those kept are dropped where the chain is followed from its start,
    /// and so is the place where `start` is no cluster of the volume: a file recording such a one
    /// follows no chain, and what led to another's clusters is nothing of its own.
    pub(crate) fn seek<E>(
        &mut self,
        start: u32,
        index: u64,
        clusters: u32,
        mut next: impl FnMut(u32, &mut Vec<BadRange>) -> Result<Option<u32>, E>,
    ) -> Result<Sought, E> {
        if start < 2 || start - 2 >= clusters {
            *self = Self::default();
            return Ok(Sought::Outside);
        }
        let behind = self.cursor.as_ref().filter(|at| at.start == start);
        if self.doubts.is_empty()
            && let Some(cluster) = behind.and_then(|at| at.behind.at(index))
        {
            return Ok(Sought::At(cluster));
        }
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
    /// The chain begins at no cluster of the volume.
    Outside,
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
            Sought::Outside => unreachable!("the start is a cluster"),
        };
        assert_eq!(at(&mut place, 5, 0), Ok(Some(5)));
        assert_eq!(at(&mut place, 5, 2), Ok(Some(3)));
        assert_eq!(asked.get(), 2);
        // In order, each further cluster is one question of the table.
        assert_eq!(at(&mut place, 5, 3), Ok(Some(70)));
        assert_eq!(asked.get(), 3);
        assert_eq!(at(&mut place, 5, 4), Ok(None));
        assert_eq!(at(&mut place, 5, 9), Ok(None));
        // A chain that returns is named at the index that would take a read round it,
        // whatever length asked for it.
        assert_eq!(at(&mut place, 20, 1), Ok(Some(21)));
        assert_eq!(at(&mut place, 20, 2), Err(()));
        assert_eq!(at(&mut place, 20, 1_000_000), Err(()));
    }

    #[test]
    fn a_read_behind_the_place_asks_the_table_nothing_and_leaves_the_place() {
        // 2 -> 3 -> 4 -> 10 -> 11 -> 20 -> 2, which returns.
        let chain = [2u32, 3, 4, 10, 11, 20];
        let mut asked = 0u32;
        let mut place = ChainPlace::default();
        let mut at = |index| {
            let before = asked;
            let sought = place.seek(2, index, 100, |cluster, _| {
                asked += 1;
                let held = chain.iter().position(|&held| held == cluster).unwrap();
                Ok::<_, ()>(Some(chain[(held + 1) % chain.len()]))
            });
            let found = match sought.expect("the table reads") {
                Sought::At(cluster) => Some(cluster),
                Sought::Repeats => None,
                _ => panic!("the chain neither ends nor begins outside"),
            };
            (found, asked - before)
        };
        assert_eq!(at(5), (Some(20), 5));
        for (index, &cluster) in chain.iter().enumerate().rev() {
            assert_eq!(at(index as u64), (Some(cluster), 0), "{index}");
        }
        // What is at fault past the place is met there, whatever was read behind it.
        assert_eq!(at(6), (None, 1));
        assert_eq!(at(1), (Some(3), 0));
        assert_eq!(at(1_000), (None, 1));
    }

    #[test]
    fn a_chain_in_more_runs_than_are_held_is_followed_again_past_them() {
        // Every cluster its own run: 2 -> 4 -> 6 -> ...
        let asked = std::cell::Cell::new(0u64);
        let mut place = ChainPlace::default();
        let mut at = |index: u64| {
            let before = asked.get();
            let sought = place.seek(2, index, 1000, |cluster, _| {
                asked.set(asked.get() + 1);
                Ok::<_, ()>(Some(cluster + 2))
            });
            assert!(
                matches!(sought, Ok(Sought::At(found)) if u64::from(found) == 2 + 2 * index),
                "{index}"
            );
            asked.get() - before
        };
        let most = MOST_RUNS as u64;
        assert_eq!(at(3 * most), 3 * most);
        assert_eq!(at(most - 1), 0, "the last that is held");
        assert_eq!(at(3 * most + 1), 1, "on from the place");
        assert_eq!(at(most), most, "from the start");
        assert_eq!(place.cursor.map(|at| at.behind.runs.len()), Some(MOST_RUNS));
    }

    #[test]
    fn a_chain_that_breaks_is_not_followed_from_its_start_for_each_read_past_the_break() {
        // 2 -> 3 -> ... -> 50, and the entry for 50 is no link.
        let mut asked = 0u32;
        let mut place = None;
        for index in 0..10_000 {
            let found = ChainCursor::seek(&mut place, 2, index, 100, |cluster| {
                asked += 1;
                if cluster == 50 {
                    Err(())
                } else {
                    Ok(Some(cluster + 1))
                }
            });
            match found {
                Ok(Sought::At(cluster)) => assert_eq!(u64::from(cluster), index + 2),
                Ok(_) => panic!("{index}: the chain neither ends nor returns"),
                Err(()) => assert!(index > 48, "{index}"),
            }
        }
        // One question for each of the 48 links, and one for each read past the last of them.
        assert_eq!(asked, 48 + (10_000 - 49));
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
        assert_eq!(doubts_at(5, 3), (true, 1), "the place is before the fault");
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
