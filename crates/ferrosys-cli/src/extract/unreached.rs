//! `extract --unreached`: the files of an ext filesystem that no path reaches, as a tree the
//! listings, the sinks and a manifest read as they read the filesystem's own.
//!
//! The tree is the library's. What is here is how it is described: each inode as the ext family
//! describes one, and, for one that nothing names, what the filesystem says of where it was.
//!
//! A file here was reached by its inode, whose record holds, and an ext filesystem keeps no
//! checksum of what its blocks hold. What was damaged may be those blocks too. So a run that
//! reads the content says that it was not checked, and ends as one that read past a deviation
//! does.

use std::fs::File;

use ferrosys::ext::{Reader, Unreached, UnreachedNode, UnreachedTop};
use ferrosys::{FsTree, NodeKind, Synthesis};

use crate::extract::{Describe, Described, Visit, ext};
use crate::json::Object;
use crate::{Error, from_read};

/// The tree of what no path reaches in `reader`'s filesystem.
pub fn view(reader: &mut Reader<File>) -> Result<Unreached<'_, File>, Error> {
    reader.unreached().map_err(from_read)
}

/// Say, on the standard error, what of the inodes in use the tree does not show, and, where the
/// run reads their `content`, that nothing holds it to what it was. Answers whether the run
/// hands out content that was not checked.
pub fn note(tree: &Unreached<'_, File>, content: bool) -> bool {
    let tool = crate::args::TOOL;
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
            "{tool}: {unlinked} {} in use with no link, as a file deleted while it was open is, \
             and not among these",
            if unlinked == 1 {
                "inode is"
            } else {
                "inodes are"
            }
        );
    }
    let found = !tree.tops().is_empty();
    if !found {
        match tree.held() {
            0 => noteln!(
                "{tool}: no inode in use has a record that holds, so no file can be found this way"
            ),
            1 => noteln!(
                "{tool}: the one inode in use whose record holds has a path that reaches it"
            ),
            held => noteln!(
                "{tool}: each of the {held} inodes in use whose record holds has a path that \
                 reaches it"
            ),
        }
    } else if content {
        noteln!(
            "{tool}: an ext filesystem keeps no checksum of a file's content, so whether these \
             files' blocks were overwritten was not checked"
        );
    }
    found && content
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
    described.unreached = top;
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

    fn each(
        &self,
        tree: &mut Unreached<'r, File>,
        synthesis: &Synthesis,
        _xattrs: bool,
        visit: &mut Visit<'_, Unreached<'r, File>>,
    ) -> Result<(), Error> {
        tree.walk_tree::<Error, _>(|tree, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            let described = described(tree, entry.path, &entry.node, synthesis)?;
            visit(tree, Some((&entry.node, entry.kind)), described)
        })
    }

    fn record(&self, tree: &Unreached<'r, File>, node: &UnreachedNode, o: &mut Object<'_>) {
        if let Some(top) = top_of(tree, node) {
            fields(o, &top);
        }
    }

    fn total(&self, tree: &Unreached<'r, File>, o: &mut Object<'_>) {
        o.u64("held", tree.held());
        o.u64("unread", tree.unread());
        o.u64("unlinked", tree.unlinked());
    }
}

/// The `unreached` object of an inode nothing names: the directory its `..` names, and what its
/// group's bitmap says of it. A field whose answer is not known is absent.
pub fn fields(o: &mut Object<'_>, top: &UnreachedTop) {
    let mut u = o.obj("unreached");
    if let Some(parent) = top.parent {
        u.u64("parent", u64::from(parent));
    }
    if let Some(marked) = top.marked_in_use {
        u.bool("marked_in_use", marked);
    }
    u.end();
}

/// What a listing row says after its path of an inode nothing names.
pub fn row_note(top: &UnreachedTop) -> String {
    let mut s = " (unreached".to_string();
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
    s.push(')');
    s
}
