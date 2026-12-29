//! The names of the directories a reader last looked in, each beside the node it leads to.
//!
//! FAT and exFAT keep a directory's entries in no order, so finding one name is a read of the
//! directory, and finding every name of a large one that way is a read of it for each. A reader
//! asked for one name after another gathers a directory's names once and looks each up here.
//! Which spellings an entry answers to, and which of two entries answering to one is taken, is
//! the family's to say, and it says so in the keys it holds an entry under.
//!
//! [`LookUp`] is how a reader comes to a name either way. A caller that asks for a child of a
//! directory is answered from the whole of it. A lookup of a path is answered by reading the
//! directory as far as the name, so what is wrong past it is nothing to that lookup, and each
//! lookup that comes to a fault meets it. The names held answer a path only where the directory
//! was read with nothing met in it, since then the two answers are one.

use std::collections::HashMap;
use std::ops::ControlFlow;

use crate::cluster_read::ClusterReader;
use crate::policy::ReadPolicy;

/// How many directories are remembered as looked in. Paths come from a listing mostly, which goes
/// back to a directory after each one in it, and each lookup goes through every directory above
/// its name.
const DIRECTORIES: usize = 32;

/// How many entries are held of all the directories together, those of the one last looked in
/// besides.
const ALL_ENTRIES: usize = 4 * ENTRIES;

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

/// What is held of a directory that was looked in.
enum Held<N> {
    /// Nothing yet: one path was looked up through it.
    Once,
    /// Nothing, since a read of the whole of it does not go through without a fault.
    Faulty,
    /// Its names, and whether the read that gathered them met nothing.
    Names { names: Names<N>, clean: bool },
}

impl<N> Held<N> {
    /// How many entries are held.
    fn entries(&self) -> usize {
        match self {
            Self::Names { names, .. } => names.entries.len(),
            Self::Once | Self::Faulty => 0,
        }
    }
}

/// What is held of the directories last looked in, the last of them at the end.
pub(crate) struct HeldNames<N>(Vec<(N, Held<N>)>);

impl<N: Copy + PartialEq> HeldNames<N> {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// What is held of `dir`, which becomes the last looked in.
    fn of(&mut self, dir: &N) -> Option<&Held<N>> {
        let at = self.0.iter().position(|(held, _)| held == dir)?;
        self.0[at..].rotate_left(1);
        self.0.last().map(|(_, held)| held)
    }

    /// Hold `held` of `dir`, in place of what was, giving up what is held of the directories
    /// looked in longest ago where there are too many or their entries are.
    fn hold(&mut self, dir: N, held: Held<N>) {
        self.0.retain(|(other, _)| *other != dir);
        let mut room = ALL_ENTRIES;
        let behind = self.0.iter().rev().take(DIRECTORIES - 1);
        let keep = behind.take_while(|(_, held)| match room.checked_sub(held.entries()) {
            Some(left) => {
                room = left;
                true
            }
            None => false,
        });
        let keep = keep.count();
        self.0.drain(..self.0.len() - keep);
        self.0.push((dir, held));
    }
}

/// The name an entry stores and the node it leads to.
pub(crate) type Named<N> = (Vec<u8>, N);

/// A reader that finds a name in a directory held in no order.
pub(crate) trait LookUp: ClusterReader {
    /// The directories last looked in.
    fn held_names(&mut self) -> &mut HeldNames<Self::Node>;
    /// The policy the reads are held to.
    fn policy_mut(&mut self) -> &mut ReadPolicy;
    /// Read `dir` and hand each of its entries to `each`: its name, its node, and the other
    /// spellings it answers to.
    fn each_name(
        &mut self,
        dir: &Self::Node,
        each: impl FnMut(Vec<u8>, Self::Node, Vec<Key>) -> ControlFlow<()>,
    ) -> Result<(), Self::Error>;
    /// The spellings an entry is looked for by, for one asked for as `name`.
    fn asked_by(&self, name: &[u8]) -> Vec<Key>;
    /// The entry of `dir` that answers to `name`, from a read of the directory as far as it.
    fn find_stored(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Named<Self::Node>>, Self::Error>;
    /// Hold an answer that is no entry's name as stored to what the family tells spellings alike
    /// by.
    fn hold_folding(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    /// The names of `dir`, as many as are held of one directory.
    fn gather(&mut self, dir: &Self::Node) -> Result<Names<Self::Node>, Self::Error> {
        let mut names = Names::new();
        self.each_name(dir, |name, node, keys| {
            if names.add(name, node, keys) {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })?;
        Ok(names)
    }

    /// The names of `dir`, where a strict read of it meets nothing at all. What it does meet is in
    /// no account: a read that rests on it meets it again.
    fn gather_clean(&mut self, dir: &Self::Node) -> Option<Names<Self::Node>> {
        let policy = std::mem::replace(self.policy_mut(), ReadPolicy::Strict);
        let account = std::mem::take(self.passed());
        let gathered = self.gather(dir);
        *self.policy_mut() = policy;
        let met = std::mem::replace(self.passed(), account);
        gathered.ok().filter(|_| met.is_empty())
    }

    /// The entry of `dir` that answers to `name` as a lookup of a path finds it: read as far as
    /// the name, or answered from the names where that is the same.
    ///
    /// The names are gathered at the second path through a directory, so one lookup costs what
    /// it reads and no more. No answer with a list of bad ranges comes from them, since what each
    /// rests on is asked as it is read.
    fn find_in_path(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Named<Self::Node>>, Self::Error> {
        if !self.listed().is_empty() {
            return self.find_stored(dir, name);
        }
        let clean = match self.held_names().of(dir) {
            Some(Held::Names { clean, .. }) => *clean,
            Some(Held::Faulty) => false,
            Some(Held::Once) => {
                let names = self.gather_clean(dir);
                let clean = names.is_some();
                let held = names.map_or(Held::Faulty, |names| Held::Names { names, clean });
                self.held_names().hold(*dir, held);
                clean
            }
            None => {
                self.held_names().hold(*dir, Held::Once);
                false
            }
        };
        if clean {
            self.find_held(dir, name)
        } else {
            self.find_stored(dir, name)
        }
    }

    /// The entry of `dir` that answers to `name`, from the directory's names as one read of the
    /// whole of it gathers them, so that name after name of one directory costs one read.
    fn find_held(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Named<Self::Node>>, Self::Error> {
        if !matches!(self.held_names().of(dir), Some(Held::Names { .. })) {
            let before = self.passed().met();
            let names = self.gather(dir)?;
            let clean = self.listed().is_empty() && self.passed().met() == before;
            self.held_names().hold(*dir, Held::Names { names, clean });
        }
        let keys = self.asked_by(name);
        let Some(Held::Names { names, .. }) = self.held_names().of(dir) else {
            return self.find_stored(dir, name);
        };
        let found = names.find(&keys);
        if let Some((AS_STORED, name, node)) = found {
            return Ok(Some((name, node)));
        }
        if !names.is_whole() {
            return self.find_stored(dir, name);
        }
        self.hold_folding()?;
        Ok(found.map(|(_, name, node)| (name, node)))
    }
}

#[cfg(test)]
mod tests {
    use super::{ALL_ENTRIES, AS_STORED, DIRECTORIES, ENTRIES, Held, HeldNames, Names};

    /// `count` entries of a directory.
    fn names(count: usize) -> Held<u32> {
        let mut names = Names::new();
        for i in 0..count {
            names.add(i.to_le_bytes().to_vec(), 1, []);
        }
        let clean = true;
        Held::Names { names, clean }
    }

    #[test]
    fn the_directories_looked_in_longest_ago_are_given_up() {
        let mut held = HeldNames::new();
        assert!(held.of(&0).is_none());
        for dir in 0..DIRECTORIES as u32 {
            held.hold(dir, Held::Once);
        }
        assert!(matches!(held.of(&0), Some(Held::Once)));
        held.hold(100, Held::Faulty);
        assert!(held.of(&1).is_none(), "the first, once 0 was looked in");
        assert!(held.of(&0).is_some() && held.of(&2).is_some());
        // Held again, it takes the place of what was held.
        held.hold(0, names(1));
        assert!(matches!(held.of(&0), Some(Held::Names { .. })));
        assert_eq!(held.0.len(), DIRECTORIES);
    }

    #[test]
    fn the_entries_held_of_all_directories_are_bounded() {
        let mut held = HeldNames::new();
        for dir in 0..12 {
            held.hold(dir, names(ENTRIES));
            let behind: usize = held.0.iter().rev().skip(1).map(|(_, h)| h.entries()).sum();
            assert!(behind <= ALL_ENTRIES, "{dir}: {behind}");
        }
        assert_eq!(held.0.len(), 1 + ALL_ENTRIES / ENTRIES);
        assert!(held.of(&11).is_some() && held.of(&0).is_none());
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
