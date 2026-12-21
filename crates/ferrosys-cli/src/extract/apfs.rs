//! Resolving and describing a path in an APFS volume.
//!
//! An APFS inode records every property a report names, birth time included, so nothing here is
//! invented and the synthesis inputs go unused: what is stored is what is reported. An inode
//! number and a link count are present; a block count is not, since what an inode's data stream
//! records is how many bytes are allocated to it rather than how many blocks.

use std::fs::File;

use ferrosys::apfs::{Node, ReadError, Reader};
use ferrosys::{Attributes, FsTree, NodeKind, Synthesis};

use crate::args::InodeId;
use crate::extract::{Describe, Described, Visit, in_one_numbering};
use crate::{Error, from_apfs_read};

/// The APFS family, as the extraction's per-family questions reach it.
pub struct Family;

impl Describe<Reader<File>> for Family {
    fn one(
        &self,
        reader: &mut Reader<File>,
        path: &[u8],
        _synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        // Not following a link in the last component, so a listing of a path naming a link
        // describes the link, which is what every other family answering this question answers.
        let node = reader.lookup_no_follow(path).map_err(from_apfs_read)?;
        let kind = reader.kind(&node).map_err(from_apfs_read)?;
        describe(reader, path.to_vec(), &node, kind, true)
    }

    fn numbered(
        &self,
        reader: &mut Reader<File>,
        inode: InodeId,
        option: &'static str,
    ) -> Result<(Node, Described), Error> {
        let number = in_one_numbering(inode, option, "apfs")?;
        let node = reader.inode(number).map_err(|e| match e {
            ReadError::MissingInode { .. } => Error::NoSuchInode(inode),
            other => from_apfs_read(other),
        })?;
        let kind = reader.kind(&node).map_err(from_apfs_read)?;
        let described = describe(reader, Vec::new(), &node, kind, true)?;
        Ok((node, described))
    }

    fn each(
        &self,
        reader: &mut Reader<File>,
        _synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut Visit<'_, Reader<File>>,
    ) -> Result<(), Error> {
        // The walk yields the root first under the empty path, which a listing does not list.
        reader.walk_tree::<Error, _>(|reader, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            let described = describe(reader, entry.path, &entry.node, entry.kind, xattrs)?;
            visit(reader, Some((&entry.node, entry.kind)), described)
        })
    }
}

/// One node, which the reader calls `kind`, as the shared description carries it.
fn describe(
    reader: &mut Reader<File>,
    path: Vec<u8>,
    node: &Node,
    kind: NodeKind,
    xattrs: bool,
) -> Result<Described, Error> {
    let attributes = if xattrs {
        reader.xattrs(node).map_err(from_apfs_read)?
    } else {
        Vec::new()
    };
    let target = if node.is_symlink() {
        Some(reader.link_target(node).map_err(from_apfs_read)?)
    } else {
        None
    };
    // A directory's record holds its child count where another inode holds its link count, so
    // only a node that is not a directory has a link count to report. A negative one is no
    // count, and is reported as none rather than as another number; the scan names it.
    let links = (!node.is_dir())
        .then(|| u32::try_from(node.links()).ok())
        .flatten();
    // A file's length is the one the reader hands it out at, which for a node a lenient read
    // has no kind of its own for is none.
    let size = match kind {
        NodeKind::File { size } => size,
        _ => node.size(),
    };
    Ok(Described {
        path,
        kind: Some(kind),
        size,
        attrs: Attributes::read(node.metadata(), attributes),
        number: Some(node.inode),
        subvolume: None,
        links,
        target,
        blocks: None,
        flags: (node.value.bsd_flags != 0).then_some(node.value.bsd_flags),
        gone: None,
    })
}
