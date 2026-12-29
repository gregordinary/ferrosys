//! Resolving and describing a path in an ext filesystem.
//!
//! An ext inode records every property a report names, so nothing here is invented and the
//! synthesis inputs go unused: what is stored is what is reported. The three fields the
//! shared description makes optional — an inode number, a link count, and a block count —
//! are all present, because this is the family they are named after.

use std::fs::File;

use ferrosys::ext::model::ROOT_INO;
use ferrosys::ext::ondisk::Inode;
use ferrosys::ext::{InodeAllocation, ReadError, Reader};
use ferrosys::{Attributes, FsTree, NodeKind, Synthesis};

use crate::args::InodeId;
use crate::extract::{Describe, Described, NotRead, Numbered, Standing, Visit, in_one_numbering};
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
        self.describe(reader, path.to_vec(), &inode)
    }

    fn describe(
        &self,
        reader: &mut Reader<File>,
        path: Vec<u8>,
        inode: &Inode,
    ) -> Result<Described, Error> {
        let xattrs = reader.xattrs(inode).map_err(from_read)?;
        let target = target_of(reader, inode).map_err(from_read)?;
        Ok(describe(reader, path, inode, xattrs, target))
    }

    fn lost_names<'r>(
        &self,
        reader: &'r mut Reader<File>,
    ) -> Result<ferrosys::ext::LostNames<'r, File>, Error> {
        reader.lost_names().map_err(from_read)
    }

    fn describe_free(
        &self,
        reader: &mut Reader<File>,
        inode: &Inode,
    ) -> Result<(Described, Vec<NotRead>), Error> {
        let mut not_read = Vec::new();
        // A source that failed says nothing of the record, and stops the run.
        let mut or_not = |field, e: ReadError| {
            let reason = e.to_string();
            let stops = from_read(e);
            if !stops.is_a_refusal() {
                return Err(stops);
            }
            not_read.push(NotRead { field, reason });
            Ok(())
        };
        let target = match target_of(reader, inode) {
            Ok(target) => target,
            Err(e) => or_not("target", e).map(|()| None)?,
        };
        let xattrs = match reader.xattrs(inode) {
            Ok(xattrs) => xattrs,
            Err(e) => or_not("xattrs", e).map(|()| Vec::new())?,
        };
        let described = describe(reader, Vec::new(), inode, xattrs, target);
        Ok((described, not_read))
    }

    fn is_root(&self, _reader: &mut Reader<File>, inode: &Inode) -> Result<bool, Error> {
        Ok(inode.number() == Some(ROOT_INO))
    }

    fn numbered(
        &self,
        reader: &mut Reader<File>,
        inode: InodeId,
        option: &'static str,
    ) -> Result<Numbered<Inode>, Error> {
        let wide = in_one_numbering(inode, option, "ext")?;
        let number = u32::try_from(wide).map_err(|_| Error::NoSuchInode(inode))?;
        let held = match reader.inode_allocation(number) {
            Ok(held) => held,
            Err(ReadError::NoSuchInode { .. }) => return Err(Error::NoSuchInode(inode)),
            Err(e) => return Err(from_read(e)),
        };
        let unknown = held == InodeAllocation::Unknown;
        let in_use = unknown || held == InodeAllocation::InUse;
        let node = match held {
            InodeAllocation::Uninitialized => None,
            _ => match reader.inode(number) {
                Ok(node) => Some(node),
                // A free inode's slot is held to nothing, so one that does not parse as a
                // record holds none.
                Err(ReadError::Parse(_)) if !in_use => None,
                Err(e) => return Err(from_read(e)),
            },
        };
        let standing = match &node {
            _ if unknown => None,
            _ if in_use => Some(Standing::InUse),
            node => Some(Standing::Free {
                deleted: node.as_ref().map(|node| node.dtime).filter(|&t| t != 0),
            }),
        };
        Ok(Numbered {
            kind: node.as_ref().and_then(|node| kind_of(reader, node)),
            node,
            number: wide,
            subvolume: None,
            standing,
        })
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
            let target = target_of(reader, &entry.node).map_err(from_read)?;
            let described = describe(reader, entry.path, &entry.node, attrs, target);
            visit(reader, Some((&entry.node, entry.kind)), described)
        })
    }
}

/// Where the symbolic link `inode` leads, which is part of what a link's name means, or none
/// for an inode that is no link.
fn target_of(reader: &mut Reader<File>, inode: &Inode) -> Result<Option<Vec<u8>>, ReadError> {
    (inode.mode & IFMT == IFLNK)
        .then(|| reader.read_symlink(inode))
        .transpose()
}

/// One inode as the shared description carries it.
fn describe(
    reader: &Reader<File>,
    path: Vec<u8>,
    inode: &Inode,
    xattrs: Vec<ferrosys::Xattr>,
    target: Option<Vec<u8>>,
) -> Described {
    let kind = kind_of(reader, inode);
    Described {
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
        unreached: None,
    }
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
