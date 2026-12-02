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
//! the format's own tools show and what a `subvol=` mount would report.

use std::fs::File;
use std::io::Write;

use ferrosys::btrfs::{Node, Reader};
use ferrosys::{Attributes, FsTree, NodeKind, Synthesis};

use crate::extract::{Describe, Described};
use crate::{Error, from_btrfs_read};

/// The btrfs family, as the extraction's per-family questions reach it.
pub struct Family;

/// How many sectors a run names one by one before it counts the rest.
const NAMED_SECTORS: usize = 16;

/// Say, on the standard error, which file data this run wrote out without the filesystem's
/// checksums vouching for it.
///
/// A strict read stops at such a sector, so this says nothing after one. A lenient read
/// writes the bytes as the volume holds them, which may be all that is left of a file, and
/// what it wrote is then output that looks whole and may not be: each sector is named, by the
/// file's inode within its subvolume and the logical address `inspect` reports it at.
pub fn note_unverified(reader: &Reader<File>) {
    let tool = crate::args::TOOL;
    let mut sectors = 0usize;
    for sector in reader.unverified_data() {
        sectors += 1;
        if sectors > NAMED_SECTORS {
            continue;
        }
        let what = if sector.mismatch {
            "does not match the checksum recorded for it"
        } else {
            "has no checksum recorded for it"
        };
        noteln!(
            "{tool}: inode {} of subvolume {}: the data at logical {} {what}; it was written \
             out as the volume holds it",
            sector.inode,
            sector.tree,
            sector.logical
        );
    }
    if sectors > NAMED_SECTORS {
        noteln!(
            "{tool}: and {} more sectors of file data the checksums do not vouch for",
            sectors - NAMED_SECTORS
        );
    }
}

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

    fn all(
        &self,
        reader: &mut Reader<File>,
        _synthesis: &Synthesis,
        xattrs: bool,
    ) -> Result<Vec<Described>, Error> {
        let mut out = Vec::new();
        // The walk yields the root first under the empty path, which is what a sink needs and
        // what a listing does not: a listing lists names, and the root has none.
        reader.walk_tree::<Error, _>(|reader, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            out.push(describe(reader, entry.path, entry.node, xattrs)?);
            Ok(())
        })?;
        Ok(out)
    }

    fn cat(
        &self,
        reader: &mut Reader<File>,
        path: &[u8],
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        // Following, here: a path naming a link and asked for its contents means the contents
        // of what it names, which is what every reader of a path does and what the ext side of
        // this command already answers.
        let node = reader.lookup(path).map_err(from_btrfs_read)?;
        if !node.is_file() {
            return Err(Error::NotAFile(path.to_vec()));
        }
        reader.read_data_to(&node, out).map_err(from_btrfs_read)?;
        Ok(())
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
        number: Some(node.inode),
        links: Some(node.item.nlink),
        target,
        // What the inode records is a byte count rather than a block count, and the shared
        // description's field is blocks — so the number that would go here is one this format
        // does not state. Reported as absent rather than divided by a block size this filesystem
        // does not allocate in.
        blocks: None,
        flags: None,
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
