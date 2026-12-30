//! The files of a filesystem that no path reaches, as a tree of their own, for the families
//! whose inodes record their own names.
//!
//! A btrfs inode and an APFS inode each record the directory they are in and the name they
//! have there. A block of the tree that does not read takes a directory's names, or a
//! directory's own inode, and leaves the files that were in the directory: each inode is
//! where it was, and still says whose it is. This module shows those inodes as a tree, by
//! what each says of itself.
//!
//! # What the tree is
//!
//! An inode no path reaches is below the directory it records, under the name it records
//! there. Where that directory is itself an inode no path reaches, the two are a directory and
//! a file in it, as they were. Where it is not, the root of the tree holds a directory standing
//! for it, named `#` and its number: a directory whose inode does not read, or one a path
//! reaches whose names for these files do not. An inode that records no name the tree can
//! give it is in the root by its own number.
//!
//! # What a name is held to
//!
//! Nothing else on the filesystem answers for a name an inode records of itself where the
//! directory's own record of it is lost, so the tree holds each to what a directory can hold.
//! A name no directory can hold, a name two inodes record in one directory, a second name of
//! a directory, and a directory that is below itself are each refused: the family judges the
//! record under its policy, and the inode keeps its other names, or stands in the root by its
//! number.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;

use crate::fidelity::Synthesis;
use crate::finding::{Family, PassedDeviations};
use crate::part::TreePart;
use crate::tree::{
    Attributes, Bound, Child, CompressedForm, FsTree, NodeKind, TreeEntry, TreeError, Usage,
};
use crate::walk::Unjoined;

/// Which blocks of a tree a reader's walks have gone on past, and whether a walk says so of
/// one only the first time it is met.
///
/// A walk that goes on past a block says whose records the block held. The pass over a whole
/// tree that finds the inodes no path reaches meets the same blocks after the walk has, and
/// says only what the walk did not.
#[derive(Default)]
pub(crate) struct LostSaid {
    /// The blocks gone on past, by the number the family knows one by.
    blocks: std::collections::BTreeSet<u64>,
    /// Whether a block gone on past before is left unsaid.
    pub(crate) once: bool,
}

impl LostSaid {
    /// Keep that a walk goes on past `block`, as far as `most` blocks, and answer whether the
    /// walk says nothing of it: where it was gone on past before and is said once.
    pub(crate) fn said_before(&mut self, block: u64, most: usize) -> bool {
        let before = if self.blocks.len() < most {
            !self.blocks.insert(block)
        } else {
            self.blocks.contains(&block)
        };
        self.once && before
    }
}

/// One inode no path reaches, as its family's read of the filesystem found it.
pub(crate) struct Stray<I> {
    /// What tells it from every other inode.
    pub(crate) id: I,
    /// Whether it is a directory.
    pub(crate) directory: bool,
    /// Each name it records of itself: the directory, and its name there.
    pub(crate) names: Vec<(I, Vec<u8>)>,
}

/// What a directory is that an inode no path reaches records as its own, where the directory
/// is not such an inode itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Elsewhere {
    /// No path reaches it and no record of it reads.
    Lost,
    /// A path reaches it, and it is a directory.
    Reached,
    /// A path reaches it, and it is another kind of file.
    NotADirectory,
}

/// Why the tree does not give an inode a name it records of itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Refusal {
    /// No directory can hold the name.
    Hostile,
    /// Another inode records the same name in the same directory.
    Repeated,
    /// The inode is a directory, and has a name already.
    SecondOfDirectory,
    /// What it records as its directory is another kind of file.
    NotADirectory,
    /// The inode is a directory, and following the name leads back to it.
    Ring,
}

impl Refusal {
    /// The refusal, as the end of a sentence about the name.
    pub(crate) const fn said(self) -> &'static str {
        match self {
            Self::Hostile => "which is not a name a directory can hold",
            Self::Repeated => "which another inode records there as well",
            Self::SecondOfDirectory => "and is a directory, which has one name",
            Self::NotADirectory => "which is not a directory",
            Self::Ring => "and is a directory that this places below itself",
        }
    }
}

/// A name the tree does not give the inode that records it.
pub(crate) struct Refused<I> {
    /// The inode.
    pub(crate) id: I,
    /// The directory it records.
    pub(crate) directory: I,
    /// The name it records there.
    pub(crate) name: Vec<u8>,
    /// Why the tree does not use it.
    pub(crate) why: Refusal,
}

/// What a name in the root of the tree of what no path reaches stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum UnreachedKind {
    /// A directory whose inode does not read. The files below the name each record it as the
    /// directory they are in, and the name is a directory standing for it.
    LostDirectory,
    /// A directory a path reaches, whose own names for the files below this one do not read.
    /// The name is a directory standing for it, and holds those files alone.
    ReachedDirectory,
    /// An inode that reads and records no name the tree can give it.
    Nameless,
}

/// One name the root of the tree of what no path reaches holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Top<I> {
    /// The directory the name stands for, or the inode it is.
    pub id: I,
    /// Which of those the name is.
    pub kind: UnreachedKind,
}

/// The inodes no path reaches, placed by what each records of itself.
pub(crate) struct Forest<I> {
    /// What the root holds, ascending.
    tops: Vec<Top<I>>,
    /// The names in each directory, in byte order, with the inode at each.
    below: HashMap<I, Vec<(Vec<u8>, I)>>,
}

impl<I: Copy + Ord + Hash> Forest<I> {
    /// Place `strays`. `elsewhere` says what a directory is that one of them records and that
    /// is not among them, and `refuse` is handed each name the tree does not use.
    pub(crate) fn grow(
        mut strays: Vec<Stray<I>>,
        elsewhere: &dyn Fn(I) -> Elsewhere,
        refuse: &mut dyn FnMut(Refused<I>),
    ) -> Self {
        strays.sort_by_key(|stray| stray.id);
        let kinds: HashMap<I, bool> = strays.iter().map(|s| (s.id, s.directory)).collect();
        let mut stands: BTreeMap<I, UnreachedKind> = BTreeMap::new();
        // Each name the tree may use: the directory, the name, and the inode that records it.
        let mut links: Vec<(I, Vec<u8>, I)> = Vec::new();
        for stray in &mut strays {
            let mut taken = false;
            for (directory, name) in std::mem::take(&mut stray.names) {
                let why = if stray.directory && taken {
                    Some(Refusal::SecondOfDirectory)
                } else if crate::path::is_hostile_component(&name) {
                    Some(Refusal::Hostile)
                } else if directory == stray.id {
                    Some(Refusal::Ring)
                } else {
                    match kinds.get(&directory) {
                        Some(true) => None,
                        Some(false) => Some(Refusal::NotADirectory),
                        None => match elsewhere(directory) {
                            Elsewhere::NotADirectory => Some(Refusal::NotADirectory),
                            Elsewhere::Lost => {
                                stands.insert(directory, UnreachedKind::LostDirectory);
                                None
                            }
                            Elsewhere::Reached => {
                                stands.insert(directory, UnreachedKind::ReachedDirectory);
                                None
                            }
                        },
                    }
                };
                match why {
                    Some(why) => refuse(Refused {
                        id: stray.id,
                        directory,
                        name,
                        why,
                    }),
                    None => {
                        taken = true;
                        links.push((directory, name, stray.id));
                    }
                }
            }
        }

        // Of two inodes recording one name in one directory, the lower-numbered has it.
        links.sort();
        let mut below: HashMap<I, Vec<(Vec<u8>, I)>> = HashMap::new();
        let mut named: HashSet<I> = HashSet::new();
        let mut parent: HashMap<I, I> = HashMap::new();
        let mut last: Option<(I, Vec<u8>)> = None;
        for (directory, name, id) in links {
            if last.as_ref() == Some(&(directory, name.clone())) {
                refuse(Refused {
                    id,
                    directory,
                    name,
                    why: Refusal::Repeated,
                });
                continue;
            }
            last = Some((directory, name.clone()));
            named.insert(id);
            if kinds.get(&id) == Some(&true) {
                parent.insert(id, directory);
            }
            below.entry(directory).or_default().push((name, id));
        }
        // A directory standing for another is in the root only while a name is below it.
        stands.retain(|directory, _| below.contains_key(directory));

        let mut alone: Vec<I> = strays
            .iter()
            .map(|stray| stray.id)
            .filter(|id| !named.contains(id))
            .collect();

        // Directories that record each other in a ring are each named, and nothing in the
        // root leads in. The lowest-numbered directory nothing leads to loses its name and
        // stands in the root, until every one is led to.
        let mut led_to: HashSet<I> = HashSet::new();
        let follow = |from: I, below: &HashMap<I, Vec<(Vec<u8>, I)>>, led_to: &mut HashSet<I>| {
            let mut stack = vec![from];
            while let Some(id) = stack.pop() {
                if led_to.insert(id)
                    && let Some(names) = below.get(&id)
                {
                    stack.extend(names.iter().map(|(_, id)| *id));
                }
            }
        };
        for &id in stands.keys().chain(&alone) {
            follow(id, &below, &mut led_to);
        }
        for stray in strays.iter().filter(|stray| stray.directory) {
            let id = stray.id;
            if led_to.contains(&id) {
                continue;
            }
            if let Some(directory) = parent.remove(&id)
                && let Some(names) = below.get_mut(&directory)
                && let Some(at) = names.iter().position(|(_, named)| *named == id)
            {
                let (name, _) = names.remove(at);
                refuse(Refused {
                    id,
                    directory,
                    name,
                    why: Refusal::Ring,
                });
            }
            alone.push(id);
            follow(id, &below, &mut led_to);
        }

        let mut tops: Vec<Top<I>> = stands
            .into_iter()
            .map(|(id, kind)| Top { id, kind })
            .chain(alone.into_iter().map(|id| Top {
                id,
                kind: UnreachedKind::Nameless,
            }))
            .collect();
        tops.sort_by_key(|top| top.id);
        Self { tops, below }
    }

    /// The names in directory `id`, in byte order, with the inode at each.
    fn names_in(&self, id: I) -> &[(Vec<u8>, I)] {
        self.below.get(&id).map_or(&[], Vec::as_slice)
    }
}

mod sealed {
    /// What keeps [`SelfNamed`](super::SelfNamed) to the readers of this crate.
    pub trait Sealed {}
}
pub(crate) use sealed::Sealed;

/// What a family's reader gives the tree of what no path reaches in its filesystem.
///
/// Implemented by the btrfs and the APFS reader, and sealed: a type outside this crate
/// implements [`FsTree`] where it has a tree of its own to give.
pub trait SelfNamed: FsTree + Sealed {
    /// What tells one inode of the filesystem from every other.
    type Id: Copy + Ord + Hash + std::fmt::Debug;

    /// The family the reader is of.
    #[doc(hidden)]
    const FAMILY: Family;

    /// The name the tree's root gives the directory or the inode `id`.
    #[doc(hidden)]
    fn top_name(id: Self::Id) -> Vec<u8>;

    /// What tells `node` from every other inode.
    #[doc(hidden)]
    fn id_of(node: &Self::Node) -> Self::Id;

    /// Whether `node` is a directory.
    #[doc(hidden)]
    fn holds_names(node: &Self::Node) -> bool;

    /// Whether `node` is a file of another kind than a directory with more names than one.
    #[doc(hidden)]
    fn has_more_names(node: &Self::Node) -> bool;

    /// The inode `id`, which the tree has at `path`, or [`None`] where its record does not read
    /// and the read goes on without it.
    #[doc(hidden)]
    fn stray(&mut self, id: Self::Id, path: &[u8]) -> Result<Option<Self::Node>, TreeError>;

    /// What `node` is, as a walk that reached it at `path` shows it, or [`None`] where a walk
    /// goes on without it.
    #[doc(hidden)]
    fn shown(&mut self, path: &[u8], node: &Self::Node) -> Result<Option<NodeKind>, TreeError>;

    /// The most names a walk of the reader yields.
    #[doc(hidden)]
    fn walk_cap(&self) -> usize;

    /// The account of the deviations the reader's reads go past.
    #[doc(hidden)]
    fn account(&mut self) -> &mut PassedDeviations;
}

/// A node of an [`Unreached`] tree: its root, a directory standing for one that is not in the
/// tree, or an inode.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Node<N, I>(Place<N, I>);

/// What a node of the tree is.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Place<N, I> {
    /// The tree's root.
    Root,
    /// A directory in the root standing for the directory `I`.
    Stands(I),
    /// An inode of the filesystem.
    Inode(N),
}

impl<N, I: Copy> Node<N, I> {
    /// The inode, or [`None`] for the tree's root and for a directory standing for another,
    /// neither of which is an inode the filesystem reads.
    #[must_use]
    pub const fn inode(&self) -> Option<&N> {
        match &self.0 {
            Place::Inode(node) => Some(node),
            Place::Root | Place::Stands(_) => None,
        }
    }

    /// The directory this one stands for, where it is one in the root standing for another.
    #[must_use]
    pub const fn stands_for(&self) -> Option<I> {
        match &self.0 {
            Place::Stands(id) => Some(*id),
            Place::Root | Place::Inode(_) => None,
        }
    }
}

/// The files of a filesystem that no path from its root reaches, as a tree.
///
/// Built by the reader's `unreached`, and named `Unreached` in the reader's own module. It is an
/// [`FsTree`], so the sinks and a manifest take it as they take the filesystem itself.
///
/// Each inode no path reaches is below the directory it records of itself, under the name it
/// records there. The root holds one name for each [`Top`]: `#` and a number. A top is a
/// directory standing for one the inodes below it record, which is not in the tree, or an
/// inode that records no name. The root and each directory standing for another are this
/// tree's own: their owner, mode and times come from the caller's [`Synthesis`]. Every other
/// node is an inode of the filesystem, read as the filesystem's own tree reads it.
pub struct Unreached<'r, S: SelfNamed> {
    reader: &'r mut S,
    forest: Forest<S::Id>,
    /// The part of the tree a walk is held to, where one was named.
    part: Option<TreePart>,
    /// How many inodes have a record that reads.
    held: u64,
    /// How many of them have no link.
    unlinked: u64,
}

/// What a name on a walk's frontier keeps: the inode or the directory it is, and whether it is
/// a directory standing for that one.
type Kept<I> = (I, bool);

/// A node of the tree over the reader `S`.
type TreeNode<S> = Node<<S as FsTree>::Node, <S as SelfNamed>::Id>;

/// One name a walk of the tree reached, and the node at it.
type Reached<S> = (Vec<u8>, TreeNode<S>);

impl<'r, S: SelfNamed> Unreached<'r, S> {
    /// The tree of `forest` over `reader`, which read `held` inodes of which `unlinked` have
    /// no link.
    pub(crate) fn new(
        reader: &'r mut S,
        forest: Forest<S::Id>,
        (held, unlinked): (u64, u64),
    ) -> Self {
        Self {
            reader,
            forest,
            part: None,
            held,
            unlinked,
        }
    }

    /// What the tree's root holds, ascending by the number each name gives.
    #[must_use]
    pub fn tops(&self) -> &[Top<S::Id>] {
        &self.forest.tops
    }

    /// The top that is or stands for `id`, where one is.
    #[must_use]
    pub fn top(&self, id: S::Id) -> Option<&Top<S::Id>> {
        let tops = &self.forest.tops;
        let at = tops.binary_search_by_key(&id, |top| top.id).ok()?;
        Some(&tops[at])
    }

    /// How many inodes have a record that reads and at least one link, whether or not a path
    /// reaches them. Zero says that no file of the filesystem can be found by its inode.
    #[must_use]
    pub const fn held(&self) -> u64 {
        self.held
    }

    /// How many inodes have a record that reads and no link: files deleted while they were
    /// open, which a mount finishes with. None of them is in the tree.
    #[must_use]
    pub const fn unlinked(&self) -> u64 {
        self.unlinked
    }

    /// The reader the tree is of.
    pub fn reader(&mut self) -> &mut S {
        self.reader
    }

    /// The node at `path` in this tree, with a symbolic link at its end given as itself. Every
    /// link before that is followed, an absolute one from this tree's root, as
    /// [`find`](FsTree::find) follows the last as well.
    ///
    /// # Errors
    ///
    /// [`TreeError::NotFound`] where the path names nothing in the tree or goes through
    /// something that is not a directory, and what reading an inode on the way refuses.
    pub fn lookup_no_follow(&mut self, path: &[u8]) -> Result<TreeNode<S>, TreeError> {
        crate::resolve::drive(self, path, false)
    }

    /// The names in `node`, a directory, in byte order, each with what a walk keeps of it.
    fn names_in(&self, node: &TreeNode<S>) -> Vec<(Vec<u8>, Kept<S::Id>)> {
        let id = match &node.0 {
            Place::Root => {
                let mut names: Vec<_> = self
                    .forest
                    .tops
                    .iter()
                    .map(|top| {
                        let stands = top.kind != UnreachedKind::Nameless;
                        (S::top_name(top.id), (top.id, stands))
                    })
                    .collect();
                names.sort();
                return names;
            }
            Place::Stands(id) => *id,
            Place::Inode(node) => S::id_of(node),
        };
        let names = self.forest.names_in(id).iter();
        names
            .map(|(name, id)| (name.clone(), (*id, false)))
            .collect()
    }

    /// The node a name leads to, or [`None`] where its inode does not read and the read goes on
    /// without it.
    fn follow(
        &mut self,
        (id, stands): Kept<S::Id>,
        path: &[u8],
    ) -> Result<Option<TreeNode<S>>, TreeError> {
        if stands {
            return Ok(Some(Node(Place::Stands(id))));
        }
        let node = self.reader.stray(id, path)?;
        Ok(node.map(|node| Node(Place::Inode(node))))
    }

    /// Whether `node` holds names.
    fn is_dir(node: &TreeNode<S>) -> bool {
        match &node.0 {
            Place::Root | Place::Stands(_) => true,
            Place::Inode(node) => S::holds_names(node),
        }
    }

    /// What `node` is, as a walk that reached it at `path` shows it, or [`None`] where a walk
    /// goes on without it.
    fn kind(&mut self, path: &[u8], node: &TreeNode<S>) -> Result<Option<NodeKind>, TreeError> {
        match &node.0 {
            Place::Root | Place::Stands(_) => Ok(Some(NodeKind::Directory)),
            Place::Inode(node) => self.reader.shown(path, node),
        }
    }

    /// The names in `node`, the directory at `path`, as the walk's frontier takes them.
    fn frontier(
        &self,
        node: &TreeNode<S>,
        path: &[u8],
    ) -> Result<Vec<Unjoined<Kept<S::Id>>>, TreeError> {
        let path: Rc<[u8]> = Rc::from(path);
        let refused = |what: &str, name: Vec<u8>| TreeError::Malformed {
            family: S::FAMILY,
            detail: format!("{}: {what}", crate::escape::printable(&name)),
        };
        crate::walk::frontier(
            &path,
            self.names_in(node),
            |name| refused("the name is not one a directory can hold", name),
            |path| {
                let detail = format!(
                    "{}: the path is longer than a path can be",
                    crate::escape::printable(&path)
                );
                TreeError::limit(S::FAMILY, Bound::PathBytes, &detail)
            },
        )
    }
}

/// The walk every family's tree is driven by, over the names the tree was placed with.
impl<S: SelfNamed> crate::walk::Walk for Unreached<'_, S> {
    type Keep = Kept<S::Id>;
    type Entry = Reached<S>;
    type Key = S::Id;
    type Error = TreeError;

    /// The names in the root are the tree's own, so they are counted beside the names the
    /// reader's walk may yield.
    fn cap(&mut self) -> usize {
        self.reader
            .walk_cap()
            .saturating_add(self.forest.tops.len())
    }

    fn seed(&mut self) -> Result<crate::walk::Seed<Self>, TreeError> {
        let root = Node(Place::Root);
        Ok((self.frontier(&root, b"")?, Vec::new()))
    }

    fn resolve(&mut self, pending: Unjoined<Kept<S::Id>>) -> Result<Option<Reached<S>>, TreeError> {
        let (path, kept) = pending.into_joined();
        let node = self.follow(kept, &path)?;
        Ok(node.map(|node| (path, node)))
    }

    fn descend_key(&self, (_, node): &Reached<S>) -> Option<S::Id> {
        match &node.0 {
            Place::Root => None,
            Place::Stands(id) => Some(*id),
            Place::Inode(inode) => S::holds_names(inode).then(|| S::id_of(inode)),
        }
    }

    fn children(
        &mut self,
        (path, node): &Reached<S>,
    ) -> Result<Vec<Unjoined<Kept<S::Id>>>, TreeError> {
        self.frontier(node, path)
    }

    /// The tree was placed with each directory once, and each name once in its directory.
    fn repeated(&mut self, _: &Reached<S>) -> Result<(), TreeError> {
        Ok(())
    }

    fn repeated_name(&mut self, _: &Unjoined<Kept<S::Id>>) -> Result<(), TreeError> {
        Ok(())
    }

    fn too_large(limit: usize) -> TreeError {
        let detail = format!("the tree holds more than {limit} names");
        TreeError::limit(S::FAMILY, Bound::Entries, &detail)
    }

    fn account(&mut self) -> Option<&mut PassedDeviations> {
        Some(self.reader.account())
    }
}

/// Where a path resolution has been: the root, a directory standing for another, or an inode.
#[derive(Clone, Copy)]
pub(crate) enum Ancestor<I> {
    /// The tree's root.
    Root,
    /// The directory standing for this one.
    Stands(I),
    /// This inode.
    Inode(I),
}

/// A path in the tree resolves as one in the filesystem does, through the symbolic links on
/// the way, with this tree's root as the root an absolute link starts from.
impl<S: SelfNamed> crate::resolve::Resolve for Unreached<'_, S> {
    type Ancestor = Ancestor<S::Id>;
    type Node = TreeNode<S>;
    type Error = TreeError;

    fn root_node(&mut self) -> Result<Self::Node, TreeError> {
        Ok(Node(Place::Root))
    }

    fn ancestor_of(&self, node: &Self::Node) -> Ancestor<S::Id> {
        match &node.0 {
            Place::Root => Ancestor::Root,
            Place::Stands(id) => Ancestor::Stands(*id),
            Place::Inode(node) => Ancestor::Inode(S::id_of(node)),
        }
    }

    fn node_at(&mut self, ancestor: Ancestor<S::Id>) -> Result<Self::Node, TreeError> {
        match ancestor {
            Ancestor::Root => Ok(Node(Place::Root)),
            Ancestor::Stands(id) => Ok(Node(Place::Stands(id))),
            Ancestor::Inode(id) => {
                let node = self.follow((id, false), b"")?;
                node.ok_or_else(|| TreeError::not_found(S::FAMILY, b""))
            }
        }
    }

    fn is_directory(&self, node: &Self::Node) -> bool {
        Self::is_dir(node)
    }

    fn find_name(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Self::Node>, TreeError> {
        let names = self.names_in(dir);
        let at = names.partition_point(|(listed, _)| listed.as_slice() < name);
        let Some((_, kept)) = names.get(at).filter(|(listed, _)| listed == name) else {
            return Ok(None);
        };
        self.follow(*kept, name)
    }

    fn read_link(&mut self, node: &Self::Node, path: &[u8]) -> Result<Option<Vec<u8>>, TreeError> {
        let Place::Inode(inode) = &node.0 else {
            return Ok(None);
        };
        match self.reader.shown(path, inode)? {
            Some(NodeKind::Symlink) => Ok(Some(self.reader.link_target(inode)?)),
            _ => Ok(None),
        }
    }

    fn not_found(&self, path: &[u8]) -> TreeError {
        TreeError::not_found(S::FAMILY, path)
    }

    fn not_a_directory(&self, _: &Self::Node, path: &[u8]) -> TreeError {
        TreeError::not_found(S::FAMILY, path)
    }

    fn too_many_links(&self, path: &[u8]) -> TreeError {
        TreeError::not_found(S::FAMILY, path)
    }
}

impl<S: SelfNamed> FsTree for Unreached<'_, S> {
    type Node = TreeNode<S>;

    fn family(&self) -> Family {
        S::FAMILY
    }

    fn max_file_bytes(&self) -> u64 {
        self.reader.max_file_bytes()
    }

    fn content_unit(&self) -> u64 {
        self.reader.content_unit()
    }

    fn passed_deviations(&self) -> &PassedDeviations {
        self.reader.passed_deviations()
    }

    fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
        self.reader.read_on_past(error)
    }

    fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, TreeEntry<Self::Node>) -> Result<(), E>,
    {
        let root = TreeEntry::new(Vec::new(), NodeKind::Directory, Node(Place::Root));
        visit(self, root)?;
        // Which inodes two names of the tree are both for, assigned as the walk meets them.
        let mut shared: HashMap<S::Id, u64> = HashMap::new();
        let part = self.part.clone();
        crate::walk::drive::<_, E>(self, part.as_ref(), |tree, (path, node)| {
            let Some(kind) = tree.kind(&path, &node)? else {
                return Ok(());
            };
            let again = match &node.0 {
                Place::Inode(inode) if S::has_more_names(inode) => Some(S::id_of(inode)),
                _ => None,
            };
            let mut entry = TreeEntry::new(path, kind, node);
            if let Some(id) = again {
                let next = shared.len() as u64;
                entry = entry.shared(*shared.entry(id).or_insert(next));
            }
            visit(tree, entry)
        })
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
        Ok(())
    }

    /// An inode's own attributes. The root and a directory standing for another are no inode,
    /// and have the caller's: a directory owned as `synthesis` says, with every time zero.
    fn stat(&mut self, node: &Self::Node, synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        match &node.0 {
            Place::Root | Place::Stands(_) => Ok(Attributes::of_no_inode(synthesis)),
            Place::Inode(inode) => self.reader.stat(inode, synthesis),
        }
    }

    fn read_bytes(
        &mut self,
        node: &Self::Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        match &node.0 {
            Place::Inode(inode) => self.reader.read_bytes(inode, offset, buf),
            Place::Root | Place::Stands(_) => Ok(0),
        }
    }

    fn bsd_flags(&mut self, node: &Self::Node) -> Result<u32, TreeError> {
        match &node.0 {
            Place::Inode(inode) => self.reader.bsd_flags(inode),
            Place::Root | Place::Stands(_) => Ok(0),
        }
    }

    fn compressed_form(&mut self, node: &Self::Node) -> Result<Option<CompressedForm>, TreeError> {
        match &node.0 {
            Place::Inode(inode) => self.reader.compressed_form(inode),
            Place::Root | Place::Stands(_) => Ok(None),
        }
    }

    fn read_fork(
        &mut self,
        node: &Self::Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        match &node.0 {
            Place::Inode(inode) => self.reader.read_fork(inode, offset, buf),
            Place::Root | Place::Stands(_) => Ok(0),
        }
    }

    fn link_target(&mut self, node: &Self::Node) -> Result<Vec<u8>, TreeError> {
        match &node.0 {
            Place::Inode(inode) => self.reader.link_target(inode),
            Place::Root | Place::Stands(_) => Err(TreeError::Malformed {
                family: S::FAMILY,
                detail: "the node is not a symbolic link".to_string(),
            }),
        }
    }

    fn find(&mut self, path: &[u8]) -> Result<Child<Self::Node>, TreeError> {
        let node = crate::resolve::drive(self, path, true)?;
        let kind = self
            .kind(path, &node)?
            .ok_or_else(|| TreeError::not_found(S::FAMILY, path))?;
        Ok(Child::new(crate::tree::last_name(path), kind, node))
    }

    fn list(&mut self, dir: &Self::Node) -> Result<Vec<Child<Self::Node>>, TreeError> {
        if !Self::is_dir(dir) {
            return Err(crate::tree::not_a_directory(S::FAMILY));
        }
        let mut out = Vec::new();
        for (name, kept) in self.names_in(dir) {
            let Some(node) = self.follow(kept, &name)? else {
                continue;
            };
            if let Some(kind) = self.kind(&name, &node)? {
                out.push(Child::new(name, kind, node));
            }
        }
        Ok(out)
    }

    fn child(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Child<Self::Node>>, TreeError> {
        if !Self::is_dir(dir) {
            return Err(crate::tree::not_a_directory(S::FAMILY));
        }
        let Some(node) = crate::resolve::Resolve::find_name(self, dir, name)? else {
            return Ok(None);
        };
        let kind = self.kind(name, &node)?;
        Ok(kind.map(|kind| Child::new(name.to_vec(), kind, node)))
    }

    fn usage(&mut self) -> Result<Usage, TreeError> {
        self.reader.usage()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stray(id: u32, directory: bool, names: &[(u32, &str)]) -> Stray<u32> {
        Stray {
            id,
            directory,
            names: names
                .iter()
                .map(|(dir, name)| (*dir, name.as_bytes().to_vec()))
                .collect(),
        }
    }

    /// The tree `strays` make where directory 2 is one a path reaches, 3 is a file one does,
    /// and every other is lost: its tops, its names by directory, and what it refused.
    #[allow(clippy::type_complexity)]
    fn grown(
        strays: Vec<Stray<u32>>,
    ) -> (
        Vec<(u32, UnreachedKind)>,
        Vec<(u32, Vec<(String, u32)>)>,
        Vec<(u32, Refusal)>,
    ) {
        let mut refused = Vec::new();
        let forest = Forest::grow(
            strays,
            &|id| match id {
                2 => Elsewhere::Reached,
                3 => Elsewhere::NotADirectory,
                _ => Elsewhere::Lost,
            },
            &mut |r: Refused<u32>| refused.push((r.id, r.why)),
        );
        let tops = forest.tops.iter().map(|top| (top.id, top.kind)).collect();
        let mut below: Vec<_> = forest
            .below
            .iter()
            .filter(|(_, names)| !names.is_empty())
            .map(|(dir, names)| {
                let names = names
                    .iter()
                    .map(|(name, id)| (String::from_utf8_lossy(name).into_owned(), *id))
                    .collect();
                (*dir, names)
            })
            .collect();
        below.sort();
        (tops, below, refused)
    }

    #[test]
    fn an_inode_is_below_the_directory_it_records_and_a_lost_one_stands_in_the_root() {
        let (tops, below, refused) = grown(vec![
            stray(20, false, &[(10, "a")]),
            stray(21, true, &[(10, "sub")]),
            stray(22, false, &[(21, "b")]),
            stray(23, false, &[(2, "c")]),
            stray(24, false, &[]),
        ]);
        assert_eq!(
            tops,
            [
                (2, UnreachedKind::ReachedDirectory),
                (10, UnreachedKind::LostDirectory),
                (24, UnreachedKind::Nameless),
            ]
        );
        assert_eq!(
            below,
            [
                (2, vec![("c".to_string(), 23)]),
                (10, vec![("a".to_string(), 20), ("sub".to_string(), 21)]),
                (21, vec![("b".to_string(), 22)]),
            ]
        );
        assert!(refused.is_empty());
    }

    #[test]
    fn a_name_the_tree_cannot_use_is_refused_and_the_inode_stands_by_its_number() {
        let (tops, below, refused) = grown(vec![
            stray(20, false, &[(10, "a/b")]),
            stray(21, false, &[(10, "..")]),
            stray(22, false, &[(3, "in-a-file")]),
            stray(23, false, &[(10, "twice")]),
            stray(24, false, &[(10, "twice")]),
            stray(25, true, &[(10, "one"), (10, "two")]),
            stray(26, false, &[(27, "below-a-file")]),
            stray(27, false, &[(10, "file")]),
        ]);
        assert_eq!(
            refused,
            [
                (20, Refusal::Hostile),
                (21, Refusal::Hostile),
                (22, Refusal::NotADirectory),
                (25, Refusal::SecondOfDirectory),
                (26, Refusal::NotADirectory),
                (24, Refusal::Repeated),
            ]
        );
        assert_eq!(
            tops,
            [
                (10, UnreachedKind::LostDirectory),
                (20, UnreachedKind::Nameless),
                (21, UnreachedKind::Nameless),
                (22, UnreachedKind::Nameless),
                (24, UnreachedKind::Nameless),
                (26, UnreachedKind::Nameless),
            ]
        );
        assert_eq!(
            below,
            [(
                10,
                vec![
                    ("file".to_string(), 27),
                    ("one".to_string(), 25),
                    ("twice".to_string(), 23),
                ]
            )]
        );
    }

    #[test]
    fn directories_that_record_each_other_are_reached_through_the_lowest() {
        let (tops, below, refused) = grown(vec![
            stray(30, true, &[(31, "a")]),
            stray(31, true, &[(32, "b")]),
            stray(32, true, &[(30, "c")]),
            stray(33, false, &[(31, "file")]),
            stray(34, true, &[(34, "self")]),
        ]);
        assert_eq!(refused, [(34, Refusal::Ring), (30, Refusal::Ring)]);
        assert_eq!(
            tops,
            [(30, UnreachedKind::Nameless), (34, UnreachedKind::Nameless)]
        );
        assert_eq!(
            below,
            [
                (30, vec![("c".to_string(), 32)]),
                (32, vec![("b".to_string(), 31)]),
                (31, vec![("file".to_string(), 33)]),
            ]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_file_with_two_names_is_below_each_directory_it_records() {
        let (tops, below, _) = grown(vec![stray(40, false, &[(10, "x"), (11, "y")])]);
        assert_eq!(
            tops,
            [
                (10, UnreachedKind::LostDirectory),
                (11, UnreachedKind::LostDirectory)
            ]
        );
        assert_eq!(
            below,
            [
                (10, vec![("x".to_string(), 40)]),
                (11, vec![("y".to_string(), 40)]),
            ]
        );
    }
}
