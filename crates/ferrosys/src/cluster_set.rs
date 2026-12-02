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
/// bounded by is one each family's geometry has already held to what the source holds.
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

#[cfg(test)]
mod tests {
    use super::*;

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
