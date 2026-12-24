//! Resolving and describing a path in a btrfs filesystem.
//!
//! A btrfs inode records every property a report names, so nothing here is invented and the
//! synthesis inputs go unused: what is stored is what is reported. Two of the three fields the
//! shared description makes optional are present — an inode number and a link count — and the
//! third is the one this format states differently, since what an inode records is how many
//! bytes of the volume it occupies rather than how many blocks.
//!
//! # An inode number here is a number within a tree
//!
//! Every other family in this tool numbers its nodes once for the whole filesystem. A btrfs
//! numbers them per subvolume, so two subvolumes each have an inode 256 and they are different
//! files. What a listing shows is the number within the subvolume the node is in, which is what
//! the format's own tools show and what a `subvol=` mount would report, and the subvolume beside
//! it.

use std::fs::File;

use ferrosys::btrfs::{Node, ReadError, Reader};
use ferrosys::{Attributes, FsTree, NodeKind, Synthesis};

use crate::args::InodeId;
use crate::extract::{Describe, Described, Numbered, Visit};
use crate::{Error, from_btrfs_read};

/// The btrfs family, as the extraction's per-family questions reach it.
pub struct Family;

impl Describe<Reader<File>> for Family {
    fn one(
        &self,
        reader: &mut Reader<File>,
        path: &[u8],
        _synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        // Not following a link in the last component, so a listing of a path naming a link
        // describes the link rather than what it points at — which is what an extraction has to
        // write, and what every other family answering this question answers.
        let node = reader.lookup_no_follow(path).map_err(from_btrfs_read)?;
        describe(reader, path.to_vec(), node, true)
    }

    fn describe(
        &self,
        reader: &mut Reader<File>,
        path: Vec<u8>,
        node: &Node,
    ) -> Result<Described, Error> {
        describe(reader, path, *node, true)
    }

    fn is_root(&self, reader: &mut Reader<File>, node: &Node) -> Result<bool, Error> {
        let top = reader.top_level();
        Ok((node.tree, node.inode) == (top.id, top.root_dir))
    }

    fn numbered(
        &self,
        reader: &mut Reader<File>,
        inode: InodeId,
        _option: &'static str,
    ) -> Result<Numbered<Node>, Error> {
        let tree = match inode.subvolume {
            Some(tree) => tree,
            None => reader.top_level().id,
        };
        let node = reader.inode(tree, inode.number).map_err(|e| match e {
            ReadError::MissingTree { .. } | ReadError::MissingInode { .. } => {
                Error::NoSuchInode(inode)
            }
            other => from_btrfs_read(other),
        })?;
        Ok(Numbered {
            kind: kind_of(&node),
            number: node.inode,
            subvolume: Some(node.tree),
            node: Some(node),
            standing: None,
        })
    }

    fn each(
        &self,
        reader: &mut Reader<File>,
        _synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut Visit<'_, Reader<File>>,
    ) -> Result<(), Error> {
        // The walk yields the root first under the empty path, which is what a sink needs and
        // what a listing does not: a listing lists names, and the root has none.
        reader.walk_tree::<Error, _>(|reader, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            let described = describe(reader, entry.path, entry.node, xattrs)?;
            visit(reader, Some((&entry.node, entry.kind)), described)
        })
    }
}

/// One node as the shared description carries it.
///
/// A symbolic link's target is read here rather than left to the caller, because a link's target
/// is part of what its name means and a listing that left it out would say less than it knows.
fn describe(
    reader: &mut Reader<File>,
    path: Vec<u8>,
    node: Node,
    xattrs: bool,
) -> Result<Described, Error> {
    let attributes = if xattrs {
        reader.xattrs(&node).map_err(from_btrfs_read)?
    } else {
        Vec::new()
    };
    let target = if node.is_symlink() {
        Some(reader.link_target(&node).map_err(from_btrfs_read)?)
    } else {
        None
    };
    Ok(Described {
        path,
        kind: kind_of(&node),
        size: node.item.size,
        attrs: Attributes::read(node.metadata(), attributes),
        // The empty directory standing where an entry names a subvolume linked elsewhere has no
        // inode of its own.
        number: (!node.stub).then_some(node.inode),
        subvolume: (!node.stub).then_some(node.tree),
        links: Some(node.item.nlink),
        target,
        // What the inode records is a byte count rather than a block count, and the shared
        // description's field is blocks — so the number that would go here is one this format
        // does not state. Reported as absent rather than divided by a block size this filesystem
        // does not allocate in.
        blocks: None,
        flags: None,
        gone: None,
        unreached: None,
    })
}

/// The file-type bits of a mode, and the types they name.
const IFMT: u32 = 0o170000;
const IFDIR: u32 = 0o040000;
const IFREG: u32 = 0o100000;
const IFLNK: u32 = 0o120000;
const IFCHR: u32 = 0o020000;
const IFBLK: u32 = 0o060000;
const IFIFO: u32 = 0o010000;
const IFSOCK: u32 = 0o140000;

/// What a node is, as the shared vocabulary names it.
///
/// A device node's numbers come out of the inode's `rdev`, which is where btrfs stores them, so
/// the kind carries them rather than the caller asking a second question.
///
/// `None` for a mode naming no file type at all, which an image read leniently can carry. The
/// description is where that is said rather than refused: draining such a tree is a
/// [`TreeError::Malformed`](ferrosys::TreeError::Malformed) from the library, and describing one
/// is what tells a person why.
fn kind_of(node: &Node) -> Option<NodeKind> {
    let (major, minor) = node.item.device();
    Some(match node.item.mode & IFMT {
        IFDIR => NodeKind::Directory,
        IFREG => NodeKind::File {
            size: node.item.size,
        },
        IFLNK => NodeKind::Symlink,
        IFCHR => NodeKind::CharDevice { major, minor },
        IFBLK => NodeKind::BlockDevice { major, minor },
        IFIFO => NodeKind::Fifo,
        IFSOCK => NodeKind::Socket,
        _ => return None,
    })
}
