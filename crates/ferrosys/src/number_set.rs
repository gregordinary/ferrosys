//! A set of numbers an image gives its own structures: a volume's clusters, a filesystem's
//! inodes, the sectors its checksums cover.
//!
//! A read that follows references an image supplies has to know which numbers it has met, and
//! the numbers run as high as the image says. [`NumberSet`] costs what is in it, so the count
//! an image claims sizes nothing.

use std::collections::HashMap;

/// The 64-number words one page holds, and the numbers they come to.
const PAGE_WORDS: usize = 64;
const PAGE_NUMBERS: u32 = 64 * PAGE_WORDS as u32;

/// A set of 32-bit numbers, one bit each, kept a page of 4,096 numbers at a time and only for
/// the pages holding a member.
///
/// A set of one number is one page of 512 bytes, whatever the highest number is. A set holding
/// every number up to some bound is one bit per number and a thirtieth again for finding the
/// pages.
pub(crate) struct NumberSet {
    /// The set's pages, by index: page `p` holds numbers `4096 * p` to `4096 * p + 4095`.
    pages: HashMap<u32, Box<[u64; PAGE_WORDS]>>,
}

impl NumberSet {
    /// An empty set.
    pub(crate) fn new() -> Self {
        Self {
            pages: HashMap::new(),
        }
    }

    /// The page, the word of it and the bit of that word `number` is.
    const fn place(number: u32) -> (u32, usize, u64) {
        let within = number % PAGE_NUMBERS;
        (
            number / PAGE_NUMBERS,
            within as usize / 64,
            1 << (within % 64),
        )
    }

    /// Add `number`, answering whether it was not already there.
    pub(crate) fn insert(&mut self, number: u32) -> bool {
        let (page, word, bit) = Self::place(number);
        let page = self
            .pages
            .entry(page)
            .or_insert_with(|| Box::new([0; PAGE_WORDS]));
        let was = page[word] & bit != 0;
        page[word] |= bit;
        !was
    }

    /// Whether `number` was added.
    pub(crate) fn contains(&self, number: u32) -> bool {
        let (page, word, bit) = Self::place(number);
        self.pages
            .get(&page)
            .is_some_and(|page| page[word] & bit != 0)
    }

    /// How many numbers were added.
    #[cfg(any(test, feature = "ext"))]
    pub(crate) fn len(&self) -> u64 {
        let words = self.pages.values().flat_map(|words| words.iter());
        words.map(|word| u64::from(word.count_ones())).sum()
    }

    /// Every number added, ascending.
    #[cfg(any(test, feature = "ext"))]
    pub(crate) fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        let mut pages: Vec<_> = self.pages.iter().collect();
        pages.sort_unstable_by_key(|&(&page, _)| page);
        pages.into_iter().flat_map(|(&page, words)| {
            (0..PAGE_NUMBERS)
                .filter(|&within| words[within as usize / 64] & (1 << (within % 64)) != 0)
                .map(move |within| page * PAGE_NUMBERS + within)
        })
    }

    /// How many pages the set holds, which is what it costs.
    #[cfg(test)]
    pub(crate) fn pages(&self) -> usize {
        self.pages.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_holds_what_was_added_and_answers_whether_it_was_new() {
        // Both sides of every word and page boundary near the start, and the last number there
        // is, against a set of the standard library's.
        let mut set = NumberSet::new();
        let mut want = std::collections::BTreeSet::new();
        let edges = [
            0,
            1,
            2,
            63,
            64,
            65,
            4095,
            4096,
            4097,
            8191,
            8192,
            12_300,
            u32::MAX,
        ];
        for number in edges.into_iter().chain(edges) {
            assert_eq!(set.insert(number), want.insert(number), "{number}");
        }
        for number in (0..13_000).chain([u32::MAX - 1, u32::MAX]) {
            assert_eq!(set.contains(number), want.contains(&number), "{number}");
        }
        assert_eq!(set.len(), want.len() as u64);
        assert!(set.iter().eq(want));
    }

    #[test]
    fn a_set_costs_what_is_in_it() {
        let mut set = NumberSet::new();
        assert_eq!(set.pages(), 0);
        for number in [2, 3, 4095, u32::MAX] {
            assert!(set.insert(number));
        }
        assert_eq!(set.pages(), 2);
    }
}
