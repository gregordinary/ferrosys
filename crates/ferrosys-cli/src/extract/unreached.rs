//! `extract --unreached`: the files of a filesystem that no path reaches, as a tree the
//! listings, the sinks and a manifest read as they read the filesystem's own.
//!
//! The tree is the library's. What is here is how it is described: each inode as its family
//! describes one, and what is said of a name in the tree's root.
//!
//! An ext inode records no name, so an inode nothing names is in the root by its number, with
//! what the filesystem says of where it was. A btrfs or APFS inode records its directory and its
//! name there, so the root holds a directory standing for each directory such inodes record
//! that is not among them.
//!
//! A file here was reached by its inode, and an ext filesystem or an APFS volume keeps no
//! checksum of what its blocks hold. What was damaged may be those blocks too. So a run that
//! reads the content of one says that it was not checked, and ends as one that read past a
//! deviation does.

use std::fs::File;

use ferrosys::btrfs::UnreachedKind;
use ferrosys::ext::{Reader, Unreached, UnreachedNode, UnreachedTop};
use ferrosys::{FsTree, NodeKind, Synthesis};

use crate::extract::{Describe, Described, ext};
use crate::json::Object;
use crate::{Error, from_read};

/// What is said of a name in the root of a tree of what no path reaches.
pub enum Top {
    /// An ext inode nothing names, and what the filesystem says of where it was.
    Numbered(UnreachedTop),
    /// A name of a tree whose inodes record their own names: which kind it is.
    Named(UnreachedKind),
}

/// A tree of what no path reaches, as the standard error says what is and is not in it.
pub trait Counted {
    /// What an inode the counts are of is beside an inode, where the format marks one in use.
    const IN_USE: &'static str;
    /// What a record of one does: holds to its checksum or its fields, or reads.
    const HOLDS: &'static str;
    /// What an inode with no link is, and what else is.
    const UNLINKED: &'static str;
    /// What is said of content the format keeps no checksum of, where it keeps none.
    const UNCHECKED: Option<&'static str>;

    /// How many inodes may have been in use and have no record that holds.
    fn unread(&self) -> u64 {
        0
    }

    /// How many inodes have no link.
    fn unlinked(&self) -> u64;

    /// How many inodes have a record that holds.
    fn held(&self) -> u64;

    /// Whether the tree holds anything.
    fn found(&self) -> bool;
}

impl Counted for Unreached<'_, File> {
    const IN_USE: &'static str = " in use";
    const HOLDS: &'static str = "holds";
    const UNLINKED: &'static str = "in use with no link, as a file deleted while it was open is";
    const UNCHECKED: Option<&'static str> = Some(
        "an ext filesystem keeps no checksum of a file's content, so whether these files' blocks \
         were overwritten was not checked",
    );

    fn unread(&self) -> u64 {
        Unreached::unread(self)
    }

    fn unlinked(&self) -> u64 {
        Unreached::unlinked(self)
    }

    fn held(&self) -> u64 {
        Unreached::held(self)
    }

    fn found(&self) -> bool {
        !self.tops().is_empty()
    }
}

/// The tree of what no path reaches in `reader`'s filesystem.
pub fn view(reader: &mut Reader<File>) -> Result<Unreached<'_, File>, Error> {
    reader.unreached().map_err(from_read)
}

/// Say, on the standard error, what of the inodes the tree does not show, and, where the run
/// reads their `content`, that nothing holds it to what it was. Answers whether the run hands
/// out content that was not checked.
pub fn note<T: Counted>(tree: &T, content: bool) -> bool {
    let tool = crate::args::TOOL;
    let (in_use, holds) = (T::IN_USE, T::HOLDS);
    let unread = tree.unread();
    if unread > 0 {
        noteln!(
            "{tool}: {unread} {} may have been in use and {} no record that holds, so what was \
             there is not known",
            if unread == 1 { "inode" } else { "inodes" },
            if unread == 1 { "has" } else { "have" }
        );
    }
    let unlinked = tree.unlinked();
    if unlinked > 0 {
        noteln!(
            "{tool}: {unlinked} {} {}, and not among these",
            if unlinked == 1 {
                "inode is"
            } else {
                "inodes are"
            },
            T::UNLINKED
        );
    }
    let found = tree.found();
    if !found {
        match tree.held() {
            0 => noteln!(
                "{tool}: no inode{in_use} has a record that {holds}, so no file can be found \
                 this way"
            ),
            1 => noteln!(
                "{tool}: the one inode{in_use} whose record {holds} has a path that reaches it"
            ),
            held => noteln!(
                "{tool}: each of the {held} inodes{in_use} whose record {holds} has a path that \
                 reaches it"
            ),
        }
        return false;
    }
    match T::UNCHECKED {
        Some(unchecked) if content => {
            noteln!("{tool}: {unchecked}");
            true
        }
        _ => false,
    }
}

/// The files no path reaches, as the listings describe them.
pub struct Family;

/// What is reported of `node`, which the tree has at `path`.
fn described(
    tree: &mut Unreached<'_, File>,
    path: Vec<u8>,
    node: &UnreachedNode,
    synthesis: &Synthesis,
) -> Result<Described, Error> {
    let Some(inode) = node.inode() else {
        // The root is the tree's own, and no inode says anything of it.
        return Ok(Described {
            path,
            kind: Some(NodeKind::Directory),
            size: 0,
            attrs: tree.stat(node, synthesis)?,
            number: None,
            subvolume: None,
            links: None,
            target: None,
            blocks: None,
            flags: None,
            gone: None,
            unreached: None,
        });
    };
    let top = top_of(tree, node);
    let mut described = ext::Family.describe(tree.reader(), path, inode)?;
    described.unreached = top.map(Top::Numbered);
    Ok(described)
}

/// What the filesystem says of `node`, where it is an inode nothing names.
fn top_of(tree: &Unreached<'_, File>, node: &UnreachedNode) -> Option<UnreachedTop> {
    tree.top(node.inode()?.number()?).copied()
}

impl<'r> Describe<Unreached<'r, File>> for Family {
    fn one(
        &self,
        tree: &mut Unreached<'r, File>,
        path: &[u8],
        synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        let node = tree.lookup_no_follow(path).map_err(from_read)?;
        described(tree, path.to_vec(), &node, synthesis)
    }

    fn listed(
        &self,
        reader: &mut Unreached<'r, File>,
        path: Vec<u8>,
        (node, _): (&UnreachedNode, NodeKind),
        synthesis: &Synthesis,
        _xattrs: bool,
    ) -> Result<Described, Error> {
        described(reader, path, node, synthesis)
    }

    fn record(&self, tree: &Unreached<'r, File>, node: &UnreachedNode, o: &mut Object<'_>) {
        if let Some(top) = top_of(tree, node) {
            fields(o, &Top::Numbered(top));
        }
    }

    fn total(&self, tree: &Unreached<'r, File>, o: &mut Object<'_>) {
        o.u64("held", tree.held());
        o.u64("unread", tree.unread());
        o.u64("unlinked", tree.unlinked());
    }
}

/// The `unreached` object of a name in the tree's root. For an ext inode nothing names: the
/// directory its `..` names, and what its group's bitmap says of it, a field whose answer is
/// not known being absent. For a name of a tree whose inodes record their own: its `kind`.
pub fn fields(o: &mut Object<'_>, top: &Top) {
    let mut u = o.obj("unreached");
    match top {
        Top::Numbered(top) => {
            if let Some(parent) = top.parent {
                u.u64("parent", u64::from(parent));
            }
            if let Some(marked) = top.marked_in_use {
                u.bool("marked_in_use", marked);
            }
        }
        Top::Named(kind) => u.str("kind", kind_word(*kind)),
    }
    u.end();
}

/// The word a JSON listing has for what a name in the root is.
const fn kind_word(kind: UnreachedKind) -> &'static str {
    match kind {
        UnreachedKind::LostDirectory => "lost-directory",
        UnreachedKind::ReachedDirectory => "reached-directory",
        _ => "nameless",
    }
}

/// What a listing row says after its path of a name in the tree's root.
pub fn row_note(top: &Top) -> String {
    let mut s = " (unreached".to_string();
    match top {
        Top::Numbered(top) => {
            match top.parent {
                Some(ferrosys::ext::model::ROOT_INO) => s.push_str("; was in the root"),
                Some(parent) => s.push_str(&format!("; was in inode {parent}")),
                None => {}
            }
            match top.marked_in_use {
                Some(true) => {}
                Some(false) => s.push_str("; the bitmap marks it free"),
                None => s.push_str("; the bitmap does not hold"),
            }
        }
        Top::Named(UnreachedKind::LostDirectory) => {
            s.push_str("; stands for the directory of that number, whose inode does not read");
        }
        Top::Named(UnreachedKind::ReachedDirectory) => s.push_str(
            "; stands for the directory of that number, which a path reaches and which names \
             none of these",
        ),
        Top::Named(_) => s.push_str("; records no name"),
    }
    s.push(')');
    s
}

/// A tree of what no path reaches whose inodes record their own names, as the listings read
/// it: the btrfs and the APFS one.
pub trait OwnNames: FsTree + Counted {
    /// The reader the tree is of.
    type Reader: FsTree;

    /// The reader the tree is of.
    fn reader(&mut self) -> &mut Self::Reader;

    /// The inode `node` is, where it is one.
    fn inode(node: &Self::Node) -> Option<&<Self::Reader as FsTree>::Node>;

    /// The directory `node` stands for, where it is one in the root standing for another: its
    /// subvolume, for a family that numbers its inodes in each apart, and its number.
    fn stands_for(node: &Self::Node) -> Option<(Option<u64>, u64)>;

    /// What `node` is in the tree's root, where it is there.
    fn top(&self, node: &Self::Node) -> Option<UnreachedKind>;

    /// The node at `path`, a symbolic link at its end given as itself.
    fn at(&mut self, path: &[u8]) -> Result<Self::Node, Error>;
}

impl Counted for ferrosys::btrfs::Unreached<'_, File> {
    const IN_USE: &'static str = "";
    const HOLDS: &'static str = "reads";
    const UNLINKED: &'static str = "with no link, as a file deleted while it was open is";
    const UNCHECKED: Option<&'static str> = None;

    fn unlinked(&self) -> u64 {
        Self::unlinked(self)
    }

    fn held(&self) -> u64 {
        Self::held(self)
    }

    fn found(&self) -> bool {
        !self.tops().is_empty()
    }
}

impl<'r> OwnNames for ferrosys::btrfs::Unreached<'r, File> {
    type Reader = ferrosys::btrfs::Reader<File>;

    fn reader(&mut self) -> &mut Self::Reader {
        Self::reader(self)
    }

    fn inode(node: &Self::Node) -> Option<&ferrosys::btrfs::Node> {
        node.inode()
    }

    fn stands_for(node: &Self::Node) -> Option<(Option<u64>, u64)> {
        let (tree, inode) = node.stands_for()?;
        Some((Some(tree), inode))
    }

    fn top(&self, node: &Self::Node) -> Option<UnreachedKind> {
        let inode = node.inode().map(|inode| (inode.tree, inode.inode));
        let id = node.stands_for().or(inode)?;
        Some(Self::top(self, id)?.kind)
    }

    fn at(&mut self, path: &[u8]) -> Result<Self::Node, Error> {
        Ok(self.lookup_no_follow(path)?)
    }
}

impl Counted for ferrosys::apfs::Unreached<'_, File> {
    const IN_USE: &'static str = "";
    const HOLDS: &'static str = "reads";
    const UNLINKED: &'static str =
        "in the volume's private directory, as a file deleted while it was open is";
    const UNCHECKED: Option<&'static str> = Some(
        "an APFS volume keeps no checksum of a file's content, so whether these files' blocks \
         were written over was not checked",
    );

    fn unlinked(&self) -> u64 {
        Self::unlinked(self)
    }

    fn held(&self) -> u64 {
        Self::held(self)
    }

    fn found(&self) -> bool {
        !self.tops().is_empty()
    }
}

impl<'r> OwnNames for ferrosys::apfs::Unreached<'r, File> {
    type Reader = ferrosys::apfs::Reader<File>;

    fn reader(&mut self) -> &mut Self::Reader {
        Self::reader(self)
    }

    fn inode(node: &Self::Node) -> Option<&ferrosys::apfs::Node> {
        node.inode()
    }

    fn stands_for(node: &Self::Node) -> Option<(Option<u64>, u64)> {
        Some((None, node.stands_for()?))
    }

    fn top(&self, node: &Self::Node) -> Option<UnreachedKind> {
        let id = node
            .stands_for()
            .or(node.inode().map(|inode| inode.inode))?;
        Some(Self::top(self, id)?.kind)
    }

    fn at(&mut self, path: &[u8]) -> Result<Self::Node, Error> {
        Ok(self.lookup_no_follow(path)?)
    }
}

/// The files no path reaches of a family whose inodes record their own names, as the listings
/// describe them: each inode as `D` describes one of the filesystem's own tree.
pub struct Named<D>(pub D);

impl<D> Named<D> {
    /// What is reported of `node`, which the tree has at `path`: an inode as the family reports
    /// one, `listed` as a `kind` where a walk reached it, and the root or a directory standing
    /// for another as a directory of the tree's own.
    fn told<T>(
        &self,
        tree: &mut T,
        path: Vec<u8>,
        (node, listed): (&T::Node, Option<(NodeKind, bool)>),
        synthesis: &Synthesis,
    ) -> Result<Described, Error>
    where
        T: OwnNames,
        D: Describe<T::Reader>,
    {
        let top = tree.top(node).map(Top::Named);
        let mut described = match (T::inode(node), listed) {
            (Some(inode), Some((kind, xattrs))) => {
                let reader = tree.reader();
                self.0
                    .listed(reader, path, (inode, kind), synthesis, xattrs)?
            }
            (Some(inode), None) => self.0.describe(tree.reader(), path, inode)?,
            (None, _) => {
                let stands = T::stands_for(node);
                Described {
                    path,
                    kind: Some(NodeKind::Directory),
                    size: 0,
                    attrs: tree.stat(node, synthesis)?,
                    number: stands.map(|(_, number)| number),
                    subvolume: stands.and_then(|(subvolume, _)| subvolume),
                    links: None,
                    target: None,
                    blocks: None,
                    flags: None,
                    gone: None,
                    unreached: None,
                }
            }
        };
        described.unreached = top;
        Ok(described)
    }
}

impl<T, D> Describe<T> for Named<D>
where
    T: OwnNames,
    D: Describe<T::Reader>,
{
    fn one(&self, tree: &mut T, path: &[u8], synthesis: &Synthesis) -> Result<Described, Error> {
        let node = tree.at(path)?;
        self.told(tree, path.to_vec(), (&node, None), synthesis)
    }

    fn listed(
        &self,
        tree: &mut T,
        path: Vec<u8>,
        (node, kind): (&T::Node, NodeKind),
        synthesis: &Synthesis,
        xattrs: bool,
    ) -> Result<Described, Error> {
        self.told(tree, path, (node, Some((kind, xattrs))), synthesis)
    }

    fn record(&self, tree: &T, node: &T::Node, o: &mut Object<'_>) {
        if let Some(kind) = tree.top(node) {
            fields(o, &Top::Named(kind));
        }
    }

    fn total(&self, tree: &T, o: &mut Object<'_>) {
        o.u64("held", tree.held());
        o.u64("unlinked", tree.unlinked());
    }
}
