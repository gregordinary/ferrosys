//! The names of the directories a reader last looked in, each beside the node it leads to.
//!
//! FAT and exFAT keep a directory's entries in no order, so finding one name is a read of the
//! directory, and finding every name of a large one that way is a read of it for each. A reader
//! asked for one name after another gathers a directory's names once and looks each up here.
//! Which spellings an entry answers to, and which of two entries answering to one is taken, is
//! the family's to say, and it says so in the keys it holds an entry under.

use std::collections::HashMap;

use crate::cache::BlockCache;

/// How many directories' names are held. Paths come from a listing mostly, which goes back to a
/// directory after each one in it, so the ones above the last looked in are worth holding.
const DIRECTORIES: usize = 4;

/// How many entries of one directory are held, which bounds what a crafted directory costs. A
/// name past them is found by reading the directory. The crate's tests are held to a few, so that
/// a small directory goes past them.
const ENTRIES: usize = if cfg!(test) { 48 } else { 1 << 18 };

/// The spelling an entry stores, which is the first an entry is looked for by.
pub(crate) const AS_STORED: u8 = 0;

/// One spelling an entry answers to. The number is what kind of spelling it is, and of two
/// entries that answer to a name the one with the lower is taken.
pub(crate) type Key = (u8, Vec<u8>);

/// The entries of one directory, as far as they were gathered, in the order it holds them.
pub(crate) struct Names<N> {
    entries: Vec<(Vec<u8>, N)>,
    by: HashMap<Key, usize>,
}

impl<N: Copy> Names<N> {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            by: HashMap::new(),
        }
    }

    /// Hold the entry stored as `name`, which leads to `node` and answers to each of `keys` as
    /// well, and say whether there is room for another.
    pub(crate) fn add(
        &mut self,
        name: Vec<u8>,
        node: N,
        keys: impl IntoIterator<Item = Key>,
    ) -> bool {
        let at = self.entries.len();
        for key in std::iter::once((AS_STORED, name.clone())).chain(keys) {
            self.by.entry(key).or_insert(at);
        }
        self.entries.push((name, node));
        self.is_whole()
    }

    /// Whether every entry of the directory is held.
    pub(crate) fn is_whole(&self) -> bool {
        self.entries.len() < ENTRIES
    }

    /// The entry a name looked for by each of `keys` leads to: the kind of spelling it was found
    /// by, the name it stores and its node. Of entries found by one kind it is the first.
    pub(crate) fn find(&self, keys: &[Key]) -> Option<(u8, Vec<u8>, N)> {
        let found = |key: &Key| self.by.get(key).map(|&at| (key.0, at));
        let (kind, at) = keys.iter().filter_map(found).min()?;
        let (name, node) = &self.entries[at];
        Some((kind, name.clone(), *node))
    }
}

/// The names of the directories last looked in, each directory under where its entries begin.
pub(crate) struct HeldNames<N>(BlockCache<(N, Names<N>)>);

impl<N: Copy + PartialEq> HeldNames<N> {
    pub(crate) fn new() -> Self {
        Self(BlockCache::new(DIRECTORIES))
    }

    /// The names of `dir`, whose entries begin at `at`, where they are held.
    pub(crate) fn of(&mut self, at: u32, dir: &N) -> Option<&Names<N>> {
        let (held, names) = self.0.get(u64::from(at))?;
        // Two entries may name one cluster and differ in how much of it they say is theirs.
        (held == dir).then_some(names)
    }

    /// Hold `names` as those of `dir`.
    pub(crate) fn hold(&mut self, at: u32, dir: N, names: Names<N>) {
        self.0.insert(u64::from(at), (dir, names));
    }
}

#[cfg(test)]
mod tests {
    use super::{AS_STORED, ENTRIES, HeldNames, Names};

    #[test]
    fn a_directory_answers_for_itself() {
        let mut names = Names::new();
        assert!(names.add(b"a".to_vec(), 1, []));
        let mut held = HeldNames::new();
        assert!(held.of(7, &70).is_none());
        held.hold(7, 70, names);
        assert!(held.of(7, &70).is_some());
        // Another directory whose entries begin in the same place.
        assert!(held.of(7, &71).is_none());
    }

    #[test]
    fn the_nearer_spelling_is_taken_and_then_the_earlier_entry() {
        let key = |kind: u8, name: &str| (kind, name.as_bytes().to_vec());
        let mut names = Names::new();
        names.add(b"Ab".to_vec(), 1, [key(1, "ab")]);
        names.add(b"aB".to_vec(), 2, [key(1, "ab"), key(2, "x")]);
        names.add(b"aB".to_vec(), 3, [key(2, "y")]);
        let find = |keys: &[_]| names.find(keys).map(|(kind, _, node)| (kind, node));
        let stored = |name| key(AS_STORED, name);
        assert_eq!(find(&[stored("aB"), key(1, "ab")]), Some((AS_STORED, 2)));
        assert_eq!(find(&[key(1, "ab"), stored("ab")]), Some((1, 1)));
        // Two keys of one kind, whichever is asked for first.
        assert_eq!(find(&[key(2, "y"), key(2, "x")]), Some((2, 2)));
        assert_eq!(find(&[stored("x")]), None);
    }

    #[test]
    fn the_entries_held_of_one_directory_are_bounded() {
        let mut names = Names::new();
        let name = |i: usize| i.to_le_bytes().to_vec();
        assert!((1..ENTRIES).all(|i| names.add(name(i), i, [])));
        assert!(names.is_whole());
        assert!(!names.add(name(ENTRIES), ENTRIES, []));
        assert!(!names.is_whole());
    }
}
