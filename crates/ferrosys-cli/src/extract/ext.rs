//! Resolving and describing a path in an ext filesystem.
//!
//! An ext inode records every property a report names, so nothing here is invented and the
//! synthesis inputs go unused: what is stored is what is reported. The three fields the
//! shared description makes optional — an inode number, a link count, and a block count —
//! are all present, because this is the family they are named after.

use std::fs::File;

use ferrosys::ext::ondisk::Inode;
use ferrosys::ext::{ReadError, Reader};
use ferrosys::{Attributes, FsTree, NodeKind, Synthesis};

use crate::args::InodeId;
use crate::extract::{Describe, Described, Visit, in_one_numbering};
use crate::{Error, from_read};

/// The file-type bits of a mode, and the types they name.
const IFMT: u16 = 0o170000;
const IFDIR: u16 = 0o040000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;
const IFCHR: u16 = 0o020000;
const IFBLK: u16 = 0o060000;
const IFIFO: u16 = 0o010000;
const IFSOCK: u16 = 0o140000;

/// The ext family, as the extraction's per-family questions reach it.
pub struct Family;

impl Describe<Reader<File>> for Family {
    fn one(
        &self,
        reader: &mut Reader<File>,
        path: &[u8],
        _synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        // The lookup holds the inode to what its entry says of it, as the walk does, so a path
        // names what the listing would show there.
        let (_, inode) = reader.lookup_no_follow(path).map_err(from_read)?;
        let xattrs = reader.xattrs(&inode).map_err(from_read)?;
        describe(reader, path.to_vec(), &inode, xattrs)
    }

    fn numbered(
        &self,
        reader: &mut Reader<File>,
        inode: InodeId,
        option: &'static str,
    ) -> Result<(Inode, Described), Error> {
        let number = in_one_numbering(inode, option, "ext")?;
        let node = u32::try_from(number)
            .map_err(|_| Error::NoSuchInode(inode))
            .and_then(|number| {
                reader.inode(number).map_err(|e| match e {
                    ReadError::NoSuchInode { .. } => Error::NoSuchInode(inode),
                    other => from_read(other),
                })
            })?;
        let xattrs = reader.xattrs(&node).map_err(from_read)?;
        let described = describe(reader, Vec::new(), &node, xattrs)?;
        Ok((node, described))
    }

    fn each(
        &self,
        reader: &mut Reader<File>,
        _synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut Visit<'_, Reader<File>>,
    ) -> Result<(), Error> {
        // The walk an extraction takes, so a listing shows what an extraction writes and passes
        // over what it passes over. It yields the root first under the empty path, which is
        // what a sink needs and what a listing does not: a listing lists names, and the root
        // has none.
        reader.walk_tree::<Error, _>(|reader, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            let attrs = if xattrs {
                reader.xattrs(&entry.node).map_err(from_read)?
            } else {
                Vec::new()
            };
            let described = describe(reader, entry.path, &entry.node, attrs)?;
            visit(reader, Some((&entry.node, entry.kind)), described)
        })
    }
}

/// One inode as the shared description carries it.
///
/// A symbolic link's target is read here rather than left to the caller, because a link's
/// target is part of what its name means and a listing that left it out would say less than
/// it knows.
fn describe(
    reader: &mut Reader<File>,
    path: Vec<u8>,
    inode: &Inode,
    xattrs: Vec<ferrosys::Xattr>,
) -> Result<Described, Error> {
    let kind = kind_of(reader, inode);
    let target = if inode.mode & IFMT == IFLNK {
        Some(reader.read_symlink(inode).map_err(from_read)?)
    } else {
        None
    };
    Ok(Described {
        path,
        kind,
        size: inode.size,
        attrs: Attributes::read(reader.metadata(inode), xattrs),
        number: inode.number().map(u64::from),
        subvolume: None,
        links: Some(u32::from(inode.links_count)),
        target,
        blocks: Some(inode.blocks),
        flags: None,
        gone: None,
    })
}

/// What an inode is, as the shared vocabulary names it.
///
/// A device node's numbers come out of the inode's block array, which is where ext stores
/// them, so the kind carries them rather than the caller asking a second question.
///
/// `None` for a mode naming no file type at all, which an image read leniently can carry.
/// The description is where that is said rather than refused: draining such a tree is a
/// [`TreeError::Malformed`](ferrosys::TreeError::Malformed) from the library, and describing
/// one is what tells a person why.
fn kind_of(reader: &Reader<File>, inode: &Inode) -> Option<NodeKind> {
    Some(match inode.mode & IFMT {
        IFDIR => NodeKind::Directory,
        IFREG => NodeKind::File { size: inode.size },
        IFLNK => NodeKind::Symlink,
        IFCHR => {
            let (major, minor) = reader.device(inode);
            NodeKind::CharDevice { major, minor }
        }
        IFBLK => {
            let (major, minor) = reader.device(inode);
            NodeKind::BlockDevice { major, minor }
        }
        IFIFO => NodeKind::Fifo,
        IFSOCK => NodeKind::Socket,
        _ => return None,
    })
}
