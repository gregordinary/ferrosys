//! Resolving and describing a path in a FAT or an exFAT volume.
//!
//! A directory entry of either format holds a name, a few attribute bits, three coarse times,
//! a first cluster, and a length, to which exFAT adds a second length. There is no field for an
//! owner, a group, permission bits, a symbolic link, a second name for a file, a device number,
//! or an extended attribute — so everything a report says about ownership and modes was filled
//! in from `--assume-owner` and `--assume-modes`, and the library's own `stat` names every
//! property that happened to.
//!
//! The three fields the shared description makes optional are all absent here. There are no
//! inode numbers, so no entry carries one; no node has a second name, so nothing counts them;
//! and neither format records a block count for a file.
//!
//! # What exFAT reports that FAT cannot
//!
//! An exFAT size here is the declared length, and the format records a second one beside it:
//! how much of the allocation was actually written. The two differ on a file a driver extended
//! without writing the extension, and a read yields zeros between them. The declared length is
//! what a listing shows, because it is what every driver reports and what a copy of the file
//! produces.

use std::fs::File;

use ferrosys::{FsTree, NodeKind, Synthesis, exfat, fat};

use crate::extract::{Describe, Described};
use crate::{Error, from_exfat_read, from_fat_read};

/// The two families, as the extraction's per-family questions reach them.
///
/// Neither lookup has a form that leaves a link unfollowed and none is wanted: neither format
/// has a symbolic link, so a path resolves to exactly one node and there is nothing to follow.
/// What an exFAT lookup does have is the volume's own up-case table, so a path in any case
/// reaches the entry a driver reading the same volume would.
pub struct Family;

impl Describe<fat::Reader<File>> for Family {
    fn one(
        &self,
        reader: &mut fat::Reader<File>,
        path: &[u8],
        synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        let node = reader.lookup(path).map_err(from_fat_read)?;
        describe(reader, path.to_vec(), &node, fat_kind(&node), synthesis)
    }

    fn listed(
        &self,
        reader: &mut fat::Reader<File>,
        path: Vec<u8>,
        (node, _): (&fat::Node, NodeKind),
        synthesis: &Synthesis,
        _xattrs: bool,
    ) -> Result<Described, Error> {
        describe(reader, path, node, fat_kind(node), synthesis)
    }
}

impl Describe<exfat::Reader<File>> for Family {
    fn one(
        &self,
        reader: &mut exfat::Reader<File>,
        path: &[u8],
        synthesis: &Synthesis,
    ) -> Result<Described, Error> {
        let node = reader.lookup(path).map_err(from_exfat_read)?;
        describe(reader, path.to_vec(), &node, exfat_kind(&node), synthesis)
    }

    fn listed(
        &self,
        reader: &mut exfat::Reader<File>,
        path: Vec<u8>,
        (node, _): (&exfat::Node, NodeKind),
        synthesis: &Synthesis,
        _xattrs: bool,
    ) -> Result<Described, Error> {
        describe(reader, path, node, exfat_kind(node), synthesis)
    }
}

/// One node as the shared description carries it, of the kind and recorded length given.
///
/// The metadata comes from the library's own `stat` rather than being assembled here, so what
/// a listing shows and what an extraction would write are the same values from the same place
/// — including which of them were invented.
fn describe<R: FsTree>(
    reader: &mut R,
    path: Vec<u8>,
    node: &R::Node,
    (kind, size): (NodeKind, u64),
    synthesis: &Synthesis,
) -> Result<Described, Error> {
    let attrs = reader.stat(node, synthesis)?;
    Ok(Described {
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
        gone: None,
        unreached: None,
    })
}

/// What a FAT node is, and the length the volume records for it.
///
/// A directory entry's length field is zero on a directory, by the format's own rule — a
/// directory's extent is however many clusters its chain holds, and the field is not where it
/// is written down. That zero is reported as it stands rather than replaced by a chain walk,
/// because a report says what the volume records, and it is the same length the library's own
/// walk carries.
fn fat_kind(node: &fat::Node) -> (NodeKind, u64) {
    if node.is_dir() {
        (NodeKind::Directory, 0)
    } else {
        let size = u64::from(node.size);
        (NodeKind::File { size }, size)
    }
}

/// What an exFAT node is, and the length the volume records for it, which it records for a
/// directory as for a file.
fn exfat_kind(node: &exfat::Node) -> (NodeKind, u64) {
    let size = node.data_length;
    if node.is_dir() {
        (NodeKind::Directory, size)
    } else {
        (NodeKind::File { size }, size)
    }
}
