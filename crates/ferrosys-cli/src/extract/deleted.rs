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
//!
//! What an entry's clusters hold is what they hold now. Where that is less than the entry
//! records, or some of the clusters are not free, a run that reads the file names it on the
//! standard error and ends as one that read past a deviation does. Where another deleted entry
//! names some of the same clusters, whose bytes they hold is not known, and that is said.

use std::collections::HashMap;
use std::fs::File;

use ferrosys::{
    Attributes, Child, DeletedEntry, DeletedRun, DeletedUnread, DeletedWalk, Family as FsFamily,
    FsTree, NodeKind, PassedDeviations, Synthesis, TreeEntry, TreeError, TreePart, Usage,
};

use crate::extract::{Describe, Described, NAMED_DEVIATIONS, Visit, gone_fields};
use crate::json::Object;
use crate::paths::{Answer, PathList};
use crate::{Error, from_exfat_read, from_fat_read};

/// What a listing or a manifest says of a deleted entry beyond what it says of a live one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Gone {
    /// Which slot of its directory the entry is.
    pub slot: u32,
    /// The clusters it names and how many of them are free now, where it names any.
    pub run: Option<DeletedRun>,
    /// For a file, how many bytes the entry records.
    pub recorded: Option<u64>,
    /// For a file, how many bytes the run gives: fewer than the entry records where the volume
    /// does not hold it whole.
    pub given: Option<u64>,
    /// The first cluster of the deleted directory it was found in, where it was found in one.
    pub directory: Option<u32>,
    /// The live file or directory that begins at the run's first cluster, where one does.
    pub live: Option<Vec<u8>>,
    /// For a directory whose entries are listed under another entry that names the same
    /// cluster, that entry's path.
    pub contents: Option<Vec<u8>>,
    /// For a file, whether the bytes the run gives may not be the file the entry records: fewer
    /// than it records, or from clusters not all known to be free.
    pub partial: bool,
    /// For a directory whose entries were read, whether it may hold more than was read.
    pub cut: bool,
    /// For a directory whose entries were not read, why.
    pub unread: Option<DeletedUnread>,
    /// For a file, another deleted entry that names some of its clusters, by its path.
    pub shared: Option<Vec<u8>>,
    /// On FAT, whether the short name's first byte is lost: whether the name is the short name
    /// with `?` where the deletion mark overwrote its first byte.
    pub first_byte_lost: Option<bool>,
    /// On FAT, whether the name is known to reach its end.
    pub name_end_seen: Option<bool>,
    /// On exFAT, whether the set's checksum holds with its in-use bits set back.
    pub intact: Option<bool>,
}

/// What a family answers about its deleted entries, for the view to be built from: the two
/// whose directory entries are a file's whole record.
pub trait Recovers: FsTree {
    /// The family's deleted entry.
    type Entry: DeletedEntry;

    /// Every deleted entry of the volume, and the directories they were found in.
    fn found(&mut self) -> Result<DeletedWalk<Self::Node, Self::Entry>, Error>;

    /// The node the entry describes, which the family's `stat` reads its metadata from.
    fn node(entry: &Self::Entry) -> Self::Node;

    /// Whether the entry describes a directory.
    fn is_dir(entry: &Self::Entry) -> bool;

    /// The length the entry records.
    fn recorded(entry: &Self::Entry) -> u64;

    /// The clusters the entry names.
    fn run(entry: &Self::Entry) -> Option<DeletedRun>;

    /// What the family's own entry says of itself, with nothing of what is around it.
    fn gone(entry: &Self::Entry) -> Gone;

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

    fn found(&mut self) -> Result<DeletedWalk<Self::Node, Self::Entry>, Error> {
        self.walk_deleted().map_err(from_fat_read)
    }

    fn node(entry: &Self::Entry) -> Self::Node {
        entry.node
    }

    fn is_dir(entry: &Self::Entry) -> bool {
        entry.node.is_dir()
    }

    fn recorded(entry: &Self::Entry) -> u64 {
        u64::from(entry.node.size)
    }

    fn run(entry: &Self::Entry) -> Option<DeletedRun> {
        entry.run
    }

    fn gone(entry: &Self::Entry) -> Gone {
        Gone {
            slot: entry.index,
            run: entry.run,
            recorded: None,
            given: None,
            directory: None,
            live: None,
            contents: None,
            partial: false,
            cut: false,
            unread: None,
            shared: None,
            first_byte_lost: Some(!entry.has_long_name),
            name_end_seen: Some(entry.name_end_seen),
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

    fn found(&mut self) -> Result<DeletedWalk<Self::Node, Self::Entry>, Error> {
        self.walk_deleted().map_err(from_exfat_read)
    }

    fn node(entry: &Self::Entry) -> Self::Node {
        entry.node
    }

    fn is_dir(entry: &Self::Entry) -> bool {
        entry.node.is_dir()
    }

    fn recorded(entry: &Self::Entry) -> u64 {
        entry.node.data_length
    }

    fn run(entry: &Self::Entry) -> Option<DeletedRun> {
        entry.run
    }

    fn gone(entry: &Self::Entry) -> Gone {
        Gone {
            slot: entry.index,
            run: entry.run,
            recorded: None,
            given: None,
            directory: None,
            live: None,
            contents: None,
            partial: false,
            cut: false,
            unread: None,
            shared: None,
            first_byte_lost: None,
            name_end_seen: None,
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

/// What one place in the view is: a live directory, by its node, or a deleted entry, by its
/// index among what the family found.
enum What<N> {
    Live(N),
    Gone(usize),
}

/// One place in the view: the place holding it and its name there, what it is, and what it
/// holds. Its path is joined when it is asked for, so a place costs its own name however deep it
/// sits.
struct Place<N> {
    /// The root holds itself.
    parent: usize,
    name: Vec<u8>,
    what: What<N>,
    /// The places it holds, in byte order of their names once the view is built.
    children: Vec<usize>,
}

/// The deleted entries of a volume, and the live directories they were found in, as a tree.
pub struct Recovered<'r, R: Recovers> {
    reader: &'r mut R,
    found: DeletedWalk<R::Node, R::Entry>,
    /// The root first, then each live directory a deleted entry is below, then every deleted
    /// entry in the order the family found them.
    places: Vec<Place<R::Node>>,
    /// How many of the places are live directories, so the place of the entry at `index` is
    /// this many past it.
    live: usize,
    /// Each entry written under a name other than its own, and whether it is a live directory
    /// that holds its name.
    renamed: Vec<(usize, bool)>,
    /// The part of the view that was chosen, where one was. What is walked, listed and said is
    /// of that part.
    part: Option<TreePart>,
}

/// The names each place holds, and whether a live directory holds the name.
type Taken = HashMap<(usize, Vec<u8>), bool>;

/// The longest name a name is made to be where it is told apart from another, in bytes: what the
/// filesystems a tree is written to take.
const NAME_BYTES: usize = 255;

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
        let directories = found.directories();
        let mut view = Self {
            reader,
            places: vec![Place {
                parent: 0,
                name: Vec::new(),
                what: What::Live(directories[0].node),
                children: Vec::new(),
            }],
            live: 0,
            renamed: Vec::new(),
            part: None,
            found,
        };
        let mut taken = Taken::new();
        // The place each directory is, by its index among the directories read.
        let mut placed: Vec<Option<usize>> = vec![None; view.found.directories().len()];
        placed[0] = Some(0);
        // Every live directory first, so no deleted entry takes a name a live path needs.
        for (index, holds) in view.holding().into_iter().enumerate().skip(1) {
            let directory = &view.found.directories()[index];
            if let Some(parent) = directory.parent
                && holds
            {
                let parent = placed[parent].expect("a directory comes after the one holding it");
                let (name, node) = (directory.name.clone(), directory.node);
                placed[index] = Some(view.place(&mut taken, parent, name, What::Live(node)));
            }
        }
        view.live = view.places.len();
        // Then each deleted entry, in the order the walk reached it, which puts a deleted
        // directory before what was found in it.
        for index in 0..view.found.entries().len() {
            let walked = &view.found.entries()[index];
            let parent = placed[walked.directory].expect("an entry comes after its directory");
            let own = walked.entry.name().to_vec();
            let slot = R::gone(&walked.entry).slot;
            let contents = walked.contents;
            let holder = taken.get(&(parent, own.clone())).copied();
            let name = match holder {
                None => own,
                Some(_) => told_apart(&own, slot, |name| {
                    taken.contains_key(&(parent, name.to_vec()))
                }),
            };
            if let Some(live) = holder {
                view.renamed.push((index, live));
            }
            let at = view.place(&mut taken, parent, name, What::Gone(index));
            if let Some(directory) = contents
                && view.found.directories()[directory].entry == Some(index)
            {
                placed[directory] = Some(at);
            }
        }
        let mut order: Vec<Vec<usize>> = view
            .places
            .iter_mut()
            .map(|place| std::mem::take(&mut place.children))
            .collect();
        for children in &mut order {
            children.sort_by(|&a, &b| view.places[a].name.cmp(&view.places[b].name));
        }
        for (place, children) in view.places.iter_mut().zip(order) {
            place.children = children;
        }
        Ok(view)
    }

    /// Which of the live directories read are in the view: those a deleted entry was found in,
    /// and those above them.
    fn holding(&self) -> Vec<bool> {
        let directories = self.found.directories();
        let mut holds = vec![false; directories.len()];
        for walked in self.found.entries() {
            let mut at = walked.directory;
            // A deleted directory is in the view as its entry, whose own directory this meets.
            while directories[at].entry.is_none() && !holds[at] {
                holds[at] = true;
                let Some(parent) = directories[at].parent else {
                    break;
                };
                at = parent;
            }
        }
        holds
    }

    /// Put `what` in `parent` under `name`, answering where it is.
    fn place(
        &mut self,
        taken: &mut Taken,
        parent: usize,
        name: Vec<u8>,
        what: What<R::Node>,
    ) -> usize {
        let at = self.places.len();
        taken.insert((parent, name.clone()), matches!(what, What::Live(_)));
        self.places[parent].children.push(at);
        self.places.push(Place {
            parent,
            name,
            what,
            children: Vec::new(),
        });
        at
    }

    /// The path of the place at `at`: the names on the way down to it, and nothing for the root.
    fn path(&self, at: usize) -> Vec<u8> {
        let mut down = Vec::new();
        let mut place = at;
        while place != 0 {
            down.push(place);
            place = self.places[place].parent;
        }
        let mut path = Vec::new();
        for &place in down.iter().rev() {
            path.push(b'/');
            path.extend_from_slice(&self.places[place].name);
        }
        path
    }

    /// Whether the entry at `index` is in the part of the view that was chosen.
    fn is_chosen(&self, index: usize) -> bool {
        self.part
            .as_ref()
            .is_none_or(|part| part.takes(&self.path(self.live + index)))
    }

    /// The entries in the part of the view that was chosen, by index and in the order found.
    fn chosen(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.found.entries().len()).filter(|&index| self.is_chosen(index))
    }

    /// Say, on the standard error, what of the deleted entries a tree written out does not show:
    /// each one written under a name other than its own, each directory whose files are under
    /// another entry that names the same cluster, each that was not read, each that may have held
    /// more, and each file whose clusters another deleted entry names too.
    pub fn note_written(&self) {
        let renamed: Vec<(usize, bool)> = self
            .renamed
            .iter()
            .copied()
            .filter(|&(index, _)| self.is_chosen(index))
            .collect();
        named(&renamed, "written under another name", |&(index, live)| {
            format!(
                "{} is written as {}: its directory holds {} of that name",
                crate::render::printable(&self.found.path(index)),
                crate::render::printable(&self.path(self.live + index)),
                if live {
                    "a live directory"
                } else {
                    "another deleted entry"
                }
            )
        });
        let earlier: Vec<usize> = self
            .chosen()
            .filter(|&i| self.read_under(i).is_some())
            .collect();
        named(&earlier, "one directory with another", |&index| {
            let under = self.read_under(index).expect("filtered on it");
            format!(
                "{} names the same cluster as {}, and what was in that directory is written there",
                crate::render::printable(&self.path(self.live + index)),
                crate::render::printable(&self.path(self.live + under)),
            )
        });
        let unread: Vec<(usize, DeletedUnread)> = self
            .chosen()
            .filter_map(|i| Some((i, self.found.entries()[i].unread?)))
            .collect();
        named(&unread, "a directory that was not read", |(index, why)| {
            format!(
                "{} was not read, so it is written with nothing in it: {why}",
                crate::render::printable(&self.path(self.live + index)),
            )
        });
        let cut: Vec<usize> = self.chosen().filter(|&i| self.is_cut(i)).collect();
        named(&cut, "a directory that may have held more", |&index| {
            format!(
                "{} may have held more than is written: what was read of it is full, and nothing \
                 left on the volume says whether it went on",
                crate::render::printable(&self.path(self.live + index)),
            )
        });
        let shared: Vec<(usize, usize)> = self
            .chosen()
            .filter_map(|i| Some((i, self.shared(i)?)))
            .collect();
        named(
            &shared,
            "a file whose clusters another deleted entry names",
            |&(index, other)| {
                format!(
                    "{} names some of the clusters {} names, and where they meet it holds what was \
                     written last",
                    crate::render::printable(&self.path(self.live + index)),
                    crate::render::printable(&self.path(self.live + other)),
                )
            },
        );
    }

    /// Say, on the standard error, how many deleted entries are not in the view because no
    /// directory can hold their names.
    pub fn note_unlisted(&self) {
        let unlisted = self.found.unlisted();
        if unlisted > 0 {
            noteln!(
                "{}: {unlisted} deleted {} a name no directory can hold, and {} not among these",
                crate::args::TOOL,
                if unlisted == 1 {
                    "entry has"
                } else {
                    "entries have"
                },
                if unlisted == 1 { "is" } else { "are" },
            );
        }
    }

    /// Name, on the standard error, each deleted file whose clusters do not hold it for certain:
    /// one the volume holds less of than its entry records, and one with a cluster that is not
    /// free. Answers whether there was one.
    pub fn note_partial(&self) -> bool {
        let partial: Vec<usize> = self
            .chosen()
            .filter(|&index| self.partial(index).is_some())
            .collect();
        named(&partial, "a file its clusters may not hold", |&index| {
            format!(
                "{}: {}",
                crate::render::printable(&self.path(self.live + index)),
                self.partial(index).expect("filtered on it")
            )
        });
        !partial.is_empty()
    }

    /// Why the bytes the entry at `index` gives may not be the file it records, or [`None`]
    /// where nothing says so. A file with no bytes recorded has none to give.
    fn partial(&self, index: usize) -> Option<String> {
        let walked = &self.found.entries()[index];
        let recorded = R::recorded(&walked.entry);
        if R::is_dir(&walked.entry) || recorded == 0 {
            return None;
        }
        let given = self.reader.length(&walked.entry);
        let Some(run) = R::run(&walked.entry) else {
            return Some(format!(
                "none of its {recorded} bytes are read: its entry names no cluster of the volume"
            ));
        };
        let mut why = Vec::new();
        if given < recorded {
            why.push(format!(
                "{given} of its {recorded} bytes are read: the volume ends before the rest"
            ));
        }
        match run.free {
            Some(free) if free == run.clusters => {}
            Some(free) => why.push(format!(
                "not free, and maybe holding another file's bytes: {} of its {} clusters",
                run.clusters - free,
                run.clusters
            )),
            None => why.push(
                "whether its clusters are free is not known, and they may hold another file's \
                 bytes"
                    .to_string(),
            ),
        }
        if let Some(live) = walked.live {
            why.push(format!(
                "{} begins at the first",
                crate::render::printable(&self.found.live_path(live))
            ));
        }
        // A live name alone is said where the clusters are not free, which it follows from.
        (!run.is_free() || given < recorded).then(|| why.join("; "))
    }

    /// For the entry at `index`, a directory whose storage was read under another entry, that
    /// one.
    fn read_under(&self, index: usize) -> Option<usize> {
        let directory = self.found.entries()[index].contents?;
        self.found.directories()[directory]
            .entry
            .filter(|&under| under != index)
    }

    /// For the entry at `index`, a file with bytes recorded, another deleted entry that names
    /// some of its clusters, where one does.
    fn shared(&self, index: usize) -> Option<usize> {
        let walked = &self.found.entries()[index];
        walked
            .shared
            .filter(|_| !R::is_dir(&walked.entry) && R::recorded(&walked.entry) > 0)
    }

    /// Whether the entry at `index` is a directory that was read and may hold more.
    fn is_cut(&self, index: usize) -> bool {
        self.found.entries()[index]
            .contents
            .map(|directory| &self.found.directories()[directory])
            .is_some_and(|directory| directory.entry == Some(index) && directory.cut)
    }

    /// What a listing says of the entry at `index` beyond what it says of a live one.
    fn gone(&self, index: usize) -> Gone {
        let walked = &self.found.entries()[index];
        let directory = self.found.directories()[walked.directory].entry;
        let file = !R::is_dir(&walked.entry);
        Gone {
            recorded: file.then(|| R::recorded(&walked.entry)),
            given: file.then(|| self.reader.length(&walked.entry)),
            partial: self.partial(index).is_some(),
            directory: directory
                .and_then(|entry| R::run(&self.found.entries()[entry].entry))
                .map(|run| run.first),
            live: walked.live.map(|live| self.found.live_path(live)),
            contents: self.read_under(index).map(|under| self.found.path(under)),
            cut: self.is_cut(index),
            unread: walked.unread,
            shared: self.shared(index).map(|other| self.found.path(other)),
            ..R::gone(&walked.entry)
        }
    }

    fn kind(&self, at: usize) -> NodeKind {
        match self.places[at].what {
            What::Live(_) => NodeKind::Directory,
            What::Gone(found) => {
                let entry = &self.found.entries()[found].entry;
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
            What::Gone(found) => R::node(&self.found.entries()[found].entry),
        }
    }

    /// The place at `at` as its directory lists it.
    fn listed(&self, at: usize) -> Child<usize> {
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
            let path = self.path(at);
            if self.part.as_ref().is_some_and(|part| !part.takes(&path)) {
                continue;
            }
            stack.extend(self.places[at].children.iter().rev());
            visit(self, TreeEntry::new(path, self.kind(at), at))?;
        }
        Ok(())
    }

    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        self.part = part;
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
            What::Gone(found) if !R::is_dir(&self.found.entries()[found].entry) => {
                let entry = &self.found.entries()[found].entry;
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

    /// The place whose path in the view is `path`, spelled as the walk spells it. Nothing that
    /// drains a tree asks this, and the two modes that resolve a path, `--cat` and `--stat`,
    /// are refused beside `--deleted`.
    fn find(&mut self, path: &[u8]) -> Result<Child<usize>, TreeError> {
        let at = (0..self.places.len())
            .find(|&at| self.path(at) == path)
            .ok_or_else(|| TreeError::not_found(self.reader.family(), path))?;
        Ok(self.listed(at))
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
            .map(|&c| self.listed(c))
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

    fn listed(
        &self,
        view: &mut Recovered<'r, R>,
        path: Vec<u8>,
        (&node, _): (&usize, NodeKind),
        synthesis: &Synthesis,
        _xattrs: bool,
    ) -> Result<Described, Error> {
        // The nodes before `live` are the directories a tree of the deleted entries stands on,
        // which no listing of the entries asks about.
        let index = node - view.live;
        let entry = &view.found.entries()[index].entry;
        let (kind, size) = if R::is_dir(entry) {
            (NodeKind::Directory, 0)
        } else {
            let size = R::recorded(entry);
            (NodeKind::File { size }, size)
        };
        let node = R::node(entry);
        Ok(Described {
            path,
            kind: Some(kind),
            size,
            attrs: view.reader.stat(&node, synthesis)?,
            number: None,
            subvolume: None,
            links: None,
            target: None,
            blocks: None,
            flags: None,
            gone: Some(view.gone(index)),
            unreached: None,
        })
    }

    fn each(
        &self,
        view: &mut Recovered<'r, R>,
        synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut Visit<'_, Recovered<'r, R>>,
    ) -> Result<(), Error> {
        // Every deleted entry, by the path it was found at and in the order it was found.
        for index in 0..view.found.entries().len() {
            if !view.is_chosen(index) {
                continue;
            }
            let at = view.live + index;
            let node = (&at, view.kind(at));
            let described = self.listed(view, view.found.path(index), node, synthesis, xattrs)?;
            // A digest of less than the entry records would be the digest of no file there was,
            // so a file the volume does not hold whole is one with no content to read here.
            let whole = described
                .gone
                .as_ref()
                .and_then(|gone| gone.given)
                .is_none_or(|given| given == described.size);
            visit(view, whole.then_some(node), described)?;
        }
        Ok(())
    }

    /// By the path a listing gives an entry, which more than one may have been found at, or by
    /// the one the view has it at, which a tree written out gives. A live directory of the view
    /// brings every deleted entry below it.
    fn choose(&self, view: &mut Recovered<'r, R>, list: &PathList) -> Result<Vec<Answer>, Error> {
        let mut places: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for at in 0..view.places.len() {
            places.entry(view.path(at)).or_default().push(at);
        }
        for index in 0..view.found.entries().len() {
            let at = view.live + index;
            let held = places.entry(view.found.path(index)).or_default();
            if !held.contains(&at) {
                held.push(at);
            }
        }
        let answers: Vec<(&Vec<u8>, Vec<Vec<u8>>)> = list
            .paths
            .iter()
            .map(|path| {
                // As a lookup takes a path: what follows the last name is no part of it.
                let end = path.iter().rposition(|&b| b != b'/').map_or(0, |at| at + 1);
                let held = places.get(&path[..end]).into_iter().flatten();
                (path, held.map(|&at| view.path(at)).collect())
            })
            .collect();
        view.keep_to(Some(TreePart::new(answers.iter().flat_map(|(_, at)| at))))?;
        Ok(answers
            .into_iter()
            .map(|(path, at)| Answer::at(path, at))
            .collect())
    }

    fn record(&self, view: &Recovered<'r, R>, at: &usize, o: &mut Object<'_>) {
        // A live directory a deleted entry is below is in the tree and is no deleted entry.
        let What::Gone(index) = view.places[*at].what else {
            return;
        };
        let gone = Gone {
            // By the path the tree has each at, as the entry's own is.
            contents: view.read_under(index).map(|u| view.path(view.live + u)),
            shared: view.shared(index).map(|u| view.path(view.live + u)),
            ..view.gone(index)
        };
        gone_fields(o, &gone);
    }

    fn total(&self, view: &Recovered<'r, R>, o: &mut Object<'_>) {
        o.u64("unlisted", view.found.unlisted());
    }
}

/// A name told apart from others: `name`, `~` and `slot`, and a count after them where that is
/// held as well. `held` says whether a name is.
///
/// It is no longer than [`NAME_BYTES`], or than `name` where that is longer, so telling a name
/// apart makes none that a host cannot hold. What gives way is the end of `name`, a character at
/// a time.
fn told_apart(name: &[u8], slot: u32, held: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let most = name.len().max(NAME_BYTES);
    let mut count = 1u64;
    loop {
        let mark = if count == 1 {
            format!("~{slot}")
        } else {
            format!("~{slot}~{count}")
        };
        let mut keep = name.len().min(most - mark.len());
        // Not inside a character: a byte of UTF-8 that continues one begins `10`.
        while keep > 0 && name.get(keep).is_some_and(|b| b & 0xC0 == 0x80) {
            keep -= 1;
        }
        let told = [&name[..keep], mark.as_bytes()].concat();
        if !held(&told) {
            return told;
        }
        count += 1;
    }
}

/// Write a line on the standard error for each of `items`, as `line` says it, and count the
/// rest past [`NAMED_DEVIATIONS`] of them, each being `what`.
fn named<T>(items: &[T], what: &str, line: impl Fn(&T) -> String) {
    for item in items.iter().take(NAMED_DEVIATIONS) {
        noteln!("{}: {}", crate::args::TOOL, line(item));
    }
    let rest = items.len().saturating_sub(NAMED_DEVIATIONS);
    if rest > 0 {
        noteln!("{}: and {rest} more, each {what}", crate::args::TOOL);
    }
}

#[cfg(test)]
mod tests {
    use super::told_apart;

    #[test]
    fn a_name_told_apart_is_new_and_no_longer_than_a_host_holds() {
        let held = |taken: &'static [&'static [u8]]| move |name: &[u8]| taken.contains(&name);
        assert_eq!(told_apart(b"a.txt", 7, held(&[])), b"a.txt~7");
        assert_eq!(told_apart(b"a.txt", 7, held(&[b"a.txt~7"])), b"a.txt~7~2");

        let full = [b'r'; 255];
        let told = told_apart(&full, 41, held(&[]));
        assert_eq!(told.len(), 255);
        assert!(told.ends_with(b"rrr~41"));
        // Whatever is held, the count makes another name.
        let twice = told_apart(&full, 41, |name| name == told);
        assert!(twice.ends_with(b"rrr~41~2"), "{twice:?}");
        assert_eq!(twice.len(), 255);

        // A character is kept whole or not at all, and a name longer than a host holds is no
        // longer for the mark.
        let wide = "\u{3a9}".repeat(200);
        let told = told_apart(wide.as_bytes(), 9, held(&[]));
        assert!(told.len() <= wide.len());
        assert!(std::str::from_utf8(&told).is_ok(), "{told:?}");
    }
}
