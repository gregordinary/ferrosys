//! `extract --deleted`: what a FAT or exFAT volume holds of the files and directories deleted
//! from it, as a tree the listings, the two sinks and a manifest read as they read a live one.
//!
//! The tree is a view. It holds the live directories the deleted entries were found in, at
//! their own paths, and in them the deleted entries, each a file or a directory as its entry
//! says, a deleted directory holding what the library found in it. No live file is in it, so
//! what a tree written out holds is what was deleted and the directories it was deleted from.
//!
//! A name is one among its siblings in a live directory, and not among deleted ones: a
//! directory may hold any number of deleted entries of one name, and a deleted directory may
//! have the name of a live one. A tree written out holds one node a path, so a deleted entry
//! whose name its directory in the view already holds is written under its name, `~`, and its
//! slot, which no other entry of its directory has, and the standard error names each one so
//! written. A listing names every entry by the path it was found at.

use std::collections::{HashMap, HashSet};
use std::fs::File;

use ferrosys::{
    Attributes, Child, DeletedRun, Family as FsFamily, FsTree, NodeKind, PassedDeviations,
    Synthesis, TreeEntry, TreeError, Usage,
};

use crate::extract::{Describe, Described, Visit};
use crate::{Error, from_exfat_read, from_fat_read};

/// What a listing says of a deleted entry beyond what it says of a live one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gone {
    /// Which slot of its directory the entry is.
    pub slot: u32,
    /// The clusters it names and how many of them are free now, where it names any.
    pub run: Option<DeletedRun>,
    /// The first cluster of the deleted directory it was found in, where it was found in one.
    pub directory: Option<u32>,
    /// On FAT, whether the short name's first byte is lost: whether the name is the short name
    /// with `?` where the deletion mark overwrote its first byte.
    pub first_byte_lost: Option<bool>,
    /// On exFAT, whether the set's checksum holds with its in-use bits set back.
    pub intact: Option<bool>,
}

/// One deleted entry a family's walk reached: the path it was found at, the entry, and the
/// deleted directory it was found in, by that directory's first cluster.
pub struct Found<E> {
    path: Vec<u8>,
    entry: E,
    directory: Option<u32>,
}

/// What a family answers about its deleted entries, for the view to be built from: the two
/// whose directory entries are a file's whole record.
pub trait Recovers: FsTree {
    /// The family's deleted entry.
    type Entry;

    /// Every deleted entry of the volume, in the order the family's walk reaches them.
    fn found(&mut self) -> Result<Vec<Found<Self::Entry>>, Error>;

    /// The node the entry describes, which the family's `stat` reads its metadata from.
    fn node(entry: &Self::Entry) -> Self::Node;

    /// The name the entry held.
    fn name(entry: &Self::Entry) -> &[u8];

    /// Whether the entry describes a directory.
    fn is_dir(entry: &Self::Entry) -> bool;

    /// The length the entry records.
    fn recorded(entry: &Self::Entry) -> u64;

    /// What a listing says of the entry beyond what it says of a live one.
    fn gone(entry: &Self::Entry, directory: Option<u32>) -> Gone;

    /// How many bytes [`read`](Self::read) gives of the entry.
    fn length(&self, entry: &Self::Entry) -> u64;

    /// Fill `buf` from `offset` in the bytes the entry's run holds.
    fn read(
        &mut self,
        entry: &Self::Entry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError>;
}

impl Recovers for ferrosys::fat::Reader<File> {
    type Entry = ferrosys::fat::Deleted;

    fn found(&mut self) -> Result<Vec<Found<Self::Entry>>, Error> {
        Ok(self
            .walk_deleted()
            .map_err(from_fat_read)?
            .into_iter()
            .map(|walked| Found {
                path: walked.path,
                entry: walked.entry,
                directory: walked.deleted_directory,
            })
            .collect())
    }

    fn node(entry: &Self::Entry) -> Self::Node {
        entry.node
    }

    fn name(entry: &Self::Entry) -> &[u8] {
        &entry.name
    }

    fn is_dir(entry: &Self::Entry) -> bool {
        entry.node.is_dir()
    }

    fn recorded(entry: &Self::Entry) -> u64 {
        u64::from(entry.node.size)
    }

    fn gone(entry: &Self::Entry, directory: Option<u32>) -> Gone {
        Gone {
            slot: entry.index,
            run: entry.run,
            directory,
            first_byte_lost: Some(!entry.has_long_name),
            intact: None,
        }
    }

    fn length(&self, entry: &Self::Entry) -> u64 {
        self.deleted_length(entry)
    }

    fn read(
        &mut self,
        entry: &Self::Entry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        Ok(self.read_deleted_into(entry, offset, buf)?)
    }
}

impl Recovers for ferrosys::exfat::Reader<File> {
    type Entry = ferrosys::exfat::Deleted;

    fn found(&mut self) -> Result<Vec<Found<Self::Entry>>, Error> {
        Ok(self
            .walk_deleted()
            .map_err(from_exfat_read)?
            .into_iter()
            .map(|walked| Found {
                path: walked.path,
                entry: walked.entry,
                directory: walked.deleted_directory,
            })
            .collect())
    }

    fn node(entry: &Self::Entry) -> Self::Node {
        entry.node
    }

    fn name(entry: &Self::Entry) -> &[u8] {
        &entry.name
    }

    fn is_dir(entry: &Self::Entry) -> bool {
        entry.node.is_dir()
    }

    fn recorded(entry: &Self::Entry) -> u64 {
        entry.node.data_length
    }

    fn gone(entry: &Self::Entry, directory: Option<u32>) -> Gone {
        Gone {
            slot: entry.index,
            run: entry.run,
            directory,
            first_byte_lost: None,
            intact: Some(entry.intact),
        }
    }

    fn length(&self, entry: &Self::Entry) -> u64 {
        self.deleted_length(entry)
    }

    fn read(
        &mut self,
        entry: &Self::Entry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        Ok(self.read_deleted_into(entry, offset, buf)?)
    }
}

/// What one place in the view is: a live directory, by its node, or a deleted entry, by where
/// it is among what the family found.
enum What<N> {
    Live(N),
    Gone(usize),
}

/// One place in the view: its path and name there, what it is, and what it holds.
struct Place<N> {
    path: Vec<u8>,
    name: Vec<u8>,
    what: What<N>,
    /// The places it holds, in byte order of their names once the view is built.
    children: Vec<usize>,
    /// Their names, which a name placed in it may not repeat.
    names: HashSet<Vec<u8>>,
}

/// The deleted entries of a volume, and the live directories they were found in, as a tree.
pub struct Recovered<'r, R: Recovers> {
    reader: &'r mut R,
    found: Vec<Found<R::Entry>>,
    /// The root first.
    places: Vec<Place<R::Node>>,
    /// Each entry written under a name other than its own: the path it was found at, and the
    /// one it is written at.
    renamed: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<'r, R: Recovers> Recovered<'r, R>
where
    R::Node: Copy,
{
    /// The view of what `reader`'s volume holds of what was deleted from it.
    ///
    /// # Errors
    ///
    /// The family's own, where a directory the walk reaches cannot be read.
    pub fn new(reader: &'r mut R) -> Result<Self, Error> {
        let found = reader.found()?;
        let root = reader.find(b"/")?.node;
        let mut view = Self {
            reader,
            found: Vec::new(),
            places: vec![Place {
                path: Vec::new(),
                name: Vec::new(),
                what: What::Live(root),
                children: Vec::new(),
                names: HashSet::new(),
            }],
            renamed: Vec::new(),
        };
        // Every live directory first, so no deleted entry takes a name a live path needs.
        let mut live: HashMap<Vec<u8>, usize> = HashMap::from([(Vec::new(), 0)]);
        for entry in &found {
            if entry.directory.is_none() {
                view.live(parent_of(&entry.path), &mut live)?;
            }
        }
        // Then each deleted entry, in the order the walk reached it, which puts a deleted
        // directory before what was found in it.
        let mut deleted: HashMap<u32, usize> = HashMap::new();
        for (index, entry) in found.iter().enumerate() {
            let parent = match entry.directory {
                None => live[parent_of(&entry.path)],
                Some(first) => match deleted.get(&first) {
                    Some(&parent) => parent,
                    None => continue,
                },
            };
            let gone = R::gone(&entry.entry, entry.directory);
            let name = view.unique(parent, R::name(&entry.entry), gone.slot);
            let at = view.place(parent, name, What::Gone(index));
            if view.places[at].name != R::name(&entry.entry) {
                view.renamed
                    .push((entry.path.clone(), view.places[at].path.clone()));
            }
            // The directory the library read by this first cluster is the first deleted one, in
            // walk order, whose free run begins there.
            if R::is_dir(&entry.entry)
                && let Some(run) = gone.run
                && run.is_free()
            {
                deleted.entry(run.first).or_insert(at);
            }
        }
        for place in &mut view.places {
            place.names.clear();
        }
        let mut order: Vec<Vec<usize>> = view.places.iter().map(|p| p.children.clone()).collect();
        for children in &mut order {
            children.sort_by(|&a, &b| view.places[a].name.cmp(&view.places[b].name));
        }
        for (place, children) in view.places.iter_mut().zip(order) {
            place.children = children;
        }
        view.found = found;
        Ok(view)
    }

    /// The place of the live directory at `path`, made with its ancestors where it is not yet
    /// in the view.
    fn live(&mut self, path: &[u8], live: &mut HashMap<Vec<u8>, usize>) -> Result<usize, Error> {
        if let Some(&at) = live.get(path) {
            return Ok(at);
        }
        let parent = self.live(parent_of(path), live)?;
        let node = self.reader.find(path)?.node;
        let name = path[parent_of(path).len() + 1..].to_vec();
        let at = self.place(parent, name, What::Live(node));
        live.insert(path.to_vec(), at);
        Ok(at)
    }

    /// A name for an entry of slot `slot` in `parent` that `parent` does not hold yet: its own,
    /// or that with `~` and the slot after it as often as it takes.
    fn unique(&self, parent: usize, name: &[u8], slot: u32) -> Vec<u8> {
        let taken = &self.places[parent].names;
        let mut name = name.to_vec();
        while taken.contains(&name) {
            name.extend_from_slice(format!("~{slot}").as_bytes());
        }
        name
    }

    /// Put `what` in `parent` under `name`, answering where it is.
    fn place(&mut self, parent: usize, name: Vec<u8>, what: What<R::Node>) -> usize {
        let at = self.places.len();
        let mut path = self.places[parent].path.clone();
        path.push(b'/');
        path.extend_from_slice(&name);
        self.places[parent].names.insert(name.clone());
        self.places[parent].children.push(at);
        self.places.push(Place {
            path,
            name,
            what,
            children: Vec::new(),
            names: HashSet::new(),
        });
        at
    }

    /// Name, on the standard error, each entry written under a name other than its own.
    pub fn note_renamed(&self) {
        for (found, written) in &self.renamed {
            noteln!(
                "{}: {} is written as {}: its directory holds another deleted entry of that name",
                crate::args::TOOL,
                crate::render::printable(found),
                crate::render::printable(written)
            );
        }
    }

    fn kind(&self, at: usize) -> NodeKind {
        match self.places[at].what {
            What::Live(_) => NodeKind::Directory,
            What::Gone(found) => {
                let entry = &self.found[found].entry;
                if R::is_dir(entry) {
                    NodeKind::Directory
                } else {
                    NodeKind::File {
                        size: self.reader.length(entry),
                    }
                }
            }
        }
    }

    fn node_at(&self, at: usize) -> R::Node {
        match self.places[at].what {
            What::Live(node) => node,
            What::Gone(found) => R::node(&self.found[found].entry),
        }
    }

    fn child(&self, at: usize) -> Child<usize> {
        Child::new(self.places[at].name.clone(), self.kind(at), at)
    }
}

impl<R: Recovers> FsTree for Recovered<'_, R>
where
    R::Node: Copy,
{
    type Node = usize;

    fn family(&self) -> FsFamily {
        self.reader.family()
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
        F: FnMut(&mut Self, TreeEntry<usize>) -> Result<(), E>,
    {
        let mut stack = vec![0usize];
        while let Some(at) = stack.pop() {
            stack.extend(self.places[at].children.iter().rev());
            let entry = TreeEntry::new(self.places[at].path.clone(), self.kind(at), at);
            visit(self, entry)?;
        }
        Ok(())
    }

    fn stat(&mut self, node: &usize, synthesis: &Synthesis) -> Result<Attributes, TreeError> {
        let node = self.node_at(*node);
        self.reader.stat(&node, synthesis)
    }

    fn read_bytes(
        &mut self,
        node: &usize,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        match self.places[*node].what {
            What::Gone(found) if !R::is_dir(&self.found[found].entry) => {
                let entry = &self.found[found].entry;
                self.reader.read(entry, offset, buf)
            }
            _ => Ok(0),
        }
    }

    fn link_target(&mut self, node: &usize) -> Result<Vec<u8>, TreeError> {
        // Neither family has a symbolic link, so the family's own refusal is the answer.
        let node = self.node_at(*node);
        self.reader.link_target(&node)
    }

    /// The place `path` names, spelled as the view spells it: `/`, or its components each
    /// after one `/`. Nothing that drains a tree asks this, and the two modes that resolve a
    /// path, `--cat` and `--stat`, are refused beside `--deleted`.
    fn find(&mut self, path: &[u8]) -> Result<Child<usize>, TreeError> {
        let key = if path == b"/" { &[][..] } else { path };
        let at = self
            .places
            .iter()
            .position(|place| place.path == key)
            .ok_or_else(|| TreeError::not_found(self.reader.family(), path))?;
        Ok(self.child(at))
    }

    fn list(&mut self, dir: &usize) -> Result<Vec<Child<usize>>, TreeError> {
        // A file is no directory, and the family's own refusal says so.
        if !matches!(self.kind(*dir), NodeKind::Directory) {
            let node = self.node_at(*dir);
            self.reader.list(&node)?;
        }
        Ok(self.places[*dir]
            .children
            .iter()
            .map(|&c| self.child(c))
            .collect())
    }

    fn usage(&mut self) -> Result<Usage, TreeError> {
        self.reader.usage()
    }
}

/// The deleted entries, as the listings describe them.
pub struct Family;

impl<'r, R: Recovers> Describe<Recovered<'r, R>> for Family
where
    R::Node: Copy,
{
    fn one(
        &self,
        _reader: &mut Recovered<'r, R>,
        _path: &[u8],
        _synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        // `--deleted` takes no path: the arguments refuse it beside `--stat`.
        Err(Error::NoSuchPath(Vec::new()))
    }

    fn each(
        &self,
        view: &mut Recovered<'r, R>,
        synthesis: &Synthesis,
        _xattrs: bool,
        visit: &mut Visit<'_, Recovered<'r, R>>,
    ) -> Result<(), Error> {
        // Where in the view each entry is, which is where its content is read.
        let mut placed = vec![None; view.found.len()];
        for (at, place) in view.places.iter().enumerate() {
            if let What::Gone(found) = place.what {
                placed[found] = Some(at);
            }
        }
        // Every deleted entry, by the path it was found at and in the order it was found,
        // whether or not the view could place it.
        for (index, placed) in placed.iter().enumerate() {
            let found = &view.found[index];
            let (path, directory) = (found.path.clone(), found.directory);
            let node = R::node(&found.entry);
            let gone = R::gone(&found.entry, directory);
            let kind = if R::is_dir(&found.entry) {
                NodeKind::Directory
            } else {
                NodeKind::File {
                    size: R::recorded(&found.entry),
                }
            };
            let size = if R::is_dir(&found.entry) {
                0
            } else {
                R::recorded(&found.entry)
            };
            let attrs = view.reader.stat(&node, synthesis)?;
            let described = Described {
                path,
                kind: Some(kind),
                size,
                attrs,
                number: None,
                subvolume: None,
                links: None,
                target: None,
                blocks: None,
                flags: None,
                gone: Some(gone),
            };
            let node = placed.as_ref().map(|at| (at, view.kind(*at)));
            visit(view, node, described)?;
        }
        Ok(())
    }
}

/// The directory part of `path`, empty for a name in the root.
fn parent_of(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(at) => &path[..at],
        None => &[],
    }
}
