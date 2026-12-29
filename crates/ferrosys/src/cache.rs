//! A bounded cache of blocks read from a source, the least recently used given up first.
//!
//! Two readers return to blocks they have already read: the ext reader to its group
//! descriptor and inode table blocks, which serve many inodes apiece, and the btrfs volume to
//! its tree blocks, whose upper levels every descent passes through. FAT and exFAT return to a
//! directory for each name looked for in it, and hold the names it was read to hold. A btrfs
//! read returns to a compressed extent for each part of it a caller asks for, and an APFS one
//! to a chunk of a compressed file, and each holds what that decodes to. One cache serves them all. Which blocks are worth holding, and what
//! is made of one, stays with the caller; this keeps a bounded number of values, each under
//! the address it was read from or under whatever else tells it from the others.
//!
//! Every value it hands back was put there by a caller that read it the way an uncached read
//! would have, and the source does not change under a reader, so nothing it holds goes stale.
//! Giving up the least recently used value first is a stack algorithm: after the same
//! accesses, what a larger cache holds is a superset of what a smaller one holds, so a larger
//! cache never misses where a smaller one hits.
//!
//! The slots are searched in order. At the few hundred a reader holds, a search costs less
//! than the read of any one block it saves.

/// At most `capacity` values, each under a key of its own: the address it was read from, unless
/// the caller names another type of key.
pub(crate) struct BlockCache<V, K = u64> {
    slots: Vec<Slot<V, K>>,
    capacity: usize,
    /// Counts accesses, so a slot's `used` orders the slots by recency.
    clock: u64,
}

struct Slot<V, K> {
    key: K,
    used: u64,
    value: V,
}

impl<V, K: Copy + PartialEq> BlockCache<V, K> {
    /// A cache of at most `capacity` values. Zero holds nothing, and every read goes to the
    /// source.
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            slots: Vec::new(),
            capacity,
            clock: 0,
        }
    }

    /// A cache holding `budget` bytes of blocks `block` bytes long, and never fewer than
    /// `floor` of them, so the largest block size a format defines still holds a working set.
    #[cfg(any(feature = "ext", feature = "btrfs", feature = "apfs"))]
    pub(crate) fn within(budget: usize, block: usize, floor: usize) -> Self {
        Self::new((budget / block.max(1)).max(floor))
    }

    /// The value held under `key`, which becomes the most recently used.
    pub(crate) fn get(&mut self, key: K) -> Option<&V> {
        self.clock += 1;
        let clock = self.clock;
        let slot = self.slots.iter_mut().find(|slot| slot.key == key)?;
        slot.used = clock;
        Some(&slot.value)
    }

    /// Hold `value` under `key`, giving up the least recently used value if the cache is
    /// full. A key is held once: a value put under a key the cache already holds takes the
    /// place of the one held, which is what a caller that read the address again, and judged
    /// what it held unfit for the question it was asking, puts back.
    pub(crate) fn insert(&mut self, key: K, value: V) {
        if self.capacity == 0 {
            return;
        }
        self.clock += 1;
        let slot = Slot {
            key,
            used: self.clock,
            value,
        };
        if let Some(held) = self.slots.iter_mut().find(|held| held.key == key) {
            *held = slot;
        } else if self.slots.len() < self.capacity {
            self.slots.push(slot);
        } else if let Some(oldest) = self.slots.iter_mut().min_by_key(|slot| slot.used) {
            *oldest = slot;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `trace` through a cache of `capacity`, inserting on every miss, and say which
    /// accesses hit.
    fn hits(capacity: usize, trace: &[u64]) -> Vec<bool> {
        let mut cache = BlockCache::new(capacity);
        trace
            .iter()
            .map(|&key| {
                let hit = cache.get(key).is_some();
                if !hit {
                    cache.insert(key, key * 10);
                }
                hit
            })
            .collect()
    }

    #[test]
    fn a_value_comes_back_under_its_key_and_the_least_recently_used_goes_first() {
        let mut cache = BlockCache::new(2);
        cache.insert(1, "one");
        cache.insert(2, "two");
        // Touching 1 makes 2 the least recently used, so 3 takes its slot.
        assert_eq!(cache.get(1), Some(&"one"));
        cache.insert(3, "three");
        assert_eq!(cache.get(2), None);
        assert_eq!(cache.get(1), Some(&"one"));
        assert_eq!(cache.get(3), Some(&"three"));
    }

    #[test]
    fn a_value_put_under_a_key_already_held_takes_its_place() {
        // What the btrfs volume does where a block held from one transaction is asked for as
        // another's: it reads the address again and puts back what it then holds. Held twice,
        // the first would go on answering and every such ask would read the source again.
        let mut cache = BlockCache::new(2);
        cache.insert(1, "stale");
        cache.insert(1, "fresh");
        assert_eq!(cache.get(1), Some(&"fresh"));
        assert_eq!(cache.slots.len(), 1, "one key, one slot");
        // And the slot it would have taken is still there for another key.
        cache.insert(2, "two");
        assert_eq!(cache.get(1), Some(&"fresh"));
        assert_eq!(cache.get(2), Some(&"two"));
    }

    #[test]
    fn a_key_is_whatever_tells_one_value_from_another() {
        // An address alone does not say what was made of what is there.
        let mut cache = BlockCache::new(2);
        cache.insert((7_u64, "zlib"), "one");
        cache.insert((7, "zstd"), "other");
        assert_eq!(cache.get((7, "zlib")), Some(&"one"));
        assert_eq!(cache.get((7, "zstd")), Some(&"other"));
        assert_eq!(cache.get((8, "zlib")), None);
    }

    #[test]
    fn a_cache_of_nothing_holds_nothing() {
        let mut cache = BlockCache::new(0);
        cache.insert(7, ());
        assert!(cache.get(7).is_none());
    }

    #[cfg(any(feature = "ext", feature = "btrfs", feature = "apfs"))]
    #[test]
    fn a_budget_is_a_count_of_blocks_and_never_too_few() {
        assert_eq!(BlockCache::<()>::within(4096, 65536, 4).capacity, 4);
        assert_eq!(BlockCache::<()>::within(256 << 10, 4096, 4).capacity, 64);
    }

    #[test]
    fn a_larger_cache_hits_wherever_a_smaller_one_does() {
        // The stack property, over a trace with the shape a tree descent has: a few hot
        // addresses revisited between long runs of cold ones.
        let mut state = 0x5eed_u64;
        let trace: Vec<u64> = (0..4000)
            .map(|step| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                if step % 3 == 0 {
                    (state >> 60) % 4
                } else {
                    (state >> 40) % 300
                }
            })
            .collect();
        let mut previous = hits(0, &trace);
        assert!(previous.iter().all(|&hit| !hit));
        for capacity in [1, 2, 4, 16, 64, 256, 512] {
            let now = hits(capacity, &trace);
            for (at, (&small, &large)) in previous.iter().zip(&now).enumerate() {
                assert!(!small || large, "capacity {capacity} missed access {at}");
            }
            previous = now;
        }
    }
}
