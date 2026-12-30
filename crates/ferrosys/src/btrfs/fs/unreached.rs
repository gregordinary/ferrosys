//! The files of a btrfs filesystem that no path reaches, as a tree of their own.
//!
//! A block of a subvolume's tree that does not read takes the records in it and leaves the
//! rest. Where the records were a directory's inode, or its names, the files that were in the
//! directory are where they were and no path leads to them. Each of their inodes still records
//! the directory it is in and its name there (documented: an `INODE_REF`, or an `INODE_EXTREF`
//! where an inode has more names than one item holds), so this module reads every inode of
//! every subvolume's tree, takes the ones a walk of the filesystem does not reach, and places
//! each by what it records of itself.
//!
//! # What counts as an inode
//!
//! An `INODE_ITEM` that reads, in a block that reads, with at least one link. An inode with no
//! link is a file deleted while it was open, and is counted apart. A subvolume's root directory
//! records no directory of its own tree, so the place it is linked at is the one the subvolume
//! records for itself in the root tree.
//!
//! # What the names in the root are
//!
//! `#` and an inode number for the top-level subvolume, and `#`, the subvolume's id, a colon
//! and the inode number for any other: the spelling that names an inode by its number
//! everywhere else.

use std::io::{Read, Seek};

use crate::finding::{Deviation, Family, PassedDeviations};
use crate::tree::{NodeKind, TreeError};
use crate::unreached::{Elsewhere, Forest, Refused, Sealed, SelfNamed, Stray};

use super::{
    Anomaly, DiskKey, InodeExtref, InodeItem, InodeRef, ItemType, MODE_DIR, Node, ReadError,
    Reader, RootRef, TreeRoot, for_each_packed, objectid, tree_name, typeless,
};

/// The files of a btrfs filesystem that no path from its root reaches, as a tree.
///
/// Built by [`Reader::unreached`]. An inode is told from every other by the id of the subvolume
/// it is in and its number there, in that order.
pub type Unreached<'r, R> = crate::unreached::Unreached<'r, Reader<R>>;

/// A node of an [`Unreached`] tree: its root, a directory standing for one that is not in the
/// tree, or an inode.
pub type UnreachedNode = crate::unreached::Node<Node, (u64, u64)>;

/// One name the root of an [`Unreached`] tree holds: the subvolume and the number of the
/// directory it stands for or the inode it is, and which of those.
pub type UnreachedTop = crate::unreached::Top<(u64, u64)>;

/// Each inode a walk reaches, by its subvolume and number, ascending, with whether it is a
/// directory.
type Reached = Vec<((u64, u64), bool)>;

/// The names an inode records of itself: each directory, by its subvolume and number, and the
/// name there.
type Names = Vec<((u64, u64), Vec<u8>)>;

/// What a pass over the subvolumes' trees gathers of the inodes no path reaches.
struct Survey {
    strays: Vec<Stray<(u64, u64)>>,
    /// The strays read from bytes the reader was told are bad, each with whether it is a
    /// directory and the ranges met.
    listed: Vec<((u64, u64), bool, Vec<crate::BadRange>)>,
    /// The inode records that do not parse.
    faults: Vec<ReadError>,
    /// The inodes and names kept so far, and the most the caller's bounds allow.
    kept: usize,
    cap: usize,
    held: u64,
    unlinked: u64,
}

impl<R: Read + Seek> Reader<R> {
    /// The inodes that no path from the root reaches, as a tree.
    ///
    /// Walks the filesystem as [`walk_with`](Self::walk_with) does, then reads every item of
    /// every subvolume's tree once. A lenient reader goes on past each block that does not
    /// read, as a walk does, and keeps it among the deviations it passed. Where nothing leads
    /// to the root directory, no path reaches anything, and the tree holds every inode that
    /// reads. A subvolume's tree whose top block does not read gives none.
    ///
    /// An inode with no link is not in the tree: [`Unreached::unlinked`] counts those.
    ///
    /// The filesystem keeps a checksum of a file's content beside it, so a file read from the
    /// tree is held to it as any other is.
    ///
    /// # Errors
    ///
    /// Under a strict policy, the first deviation met, which an inode no path reaches is not by
    /// itself: a name an inode records that the tree cannot give it is
    /// [`ReadError::OwnName`]. Under either, [`ReadError::Io`] where the source fails, and
    /// [`ReadError::WalkTooLarge`] where the inodes and their names are more than
    /// [`Limits::max_walk_entries`](crate::Limits::max_walk_entries).
    pub fn unreached(&mut self) -> Result<Unreached<'_, R>, ReadError> {
        let reached = self.reached()?;
        let cap = self.limits().max_walk_entries;
        let mut survey = Survey {
            strays: Vec::new(),
            listed: Vec::new(),
            faults: Vec::new(),
            kept: 0,
            cap,
            held: 0,
            unlinked: 0,
        };
        let trees: Vec<(u64, TreeRoot, u64)> = self
            .subvolumes
            .iter()
            .map(|sub| (sub.id, sub.root, sub.root_dir))
            .collect();
        // The walk has said, of each block it went on past, whose records the block held.
        let once = self.volume.say_lost_once(true);
        let surveyed = trees.iter().try_for_each(|&tree| {
            match self.survey(tree, &reached, &mut survey) {
                // The top of the tree does not read, and the tree is found through it.
                Err(lost) if self.volume.passes_lost(&lost) => {
                    let anomaly = Anomaly::of(&lost);
                    let detail = format!(
                        "{}: {}; it is the top of the tree, so no inode of the tree is found",
                        tree_name(tree.0),
                        anomaly.detail
                    );
                    self.volume.note(&Anomaly {
                        tree: Some(tree.0),
                        detail,
                        ..anomaly
                    });
                    Ok(())
                }
                surveyed => surveyed,
            }
        });
        self.volume.say_lost_once(once);
        surveyed?;
        if survey.kept > cap {
            return Err(ReadError::WalkTooLarge { limit: cap });
        }
        for fault in std::mem::take(&mut survey.faults) {
            self.volume.pass(fault)?;
        }
        for (id, directory, met) in std::mem::take(&mut survey.listed) {
            self.hold_record_of(id, "the inode", &met, None, directory)?;
        }
        // A subvolume's root directory records itself as its own, and is linked where the
        // subvolume's own record in the root tree says.
        for (tree, _, root_dir) in trees {
            let id = (tree, root_dir);
            let Ok(at) = survey.strays.binary_search_by_key(&id, |stray| stray.id) else {
                continue;
            };
            survey.strays[at].names = self.linked_at(tree)?;
        }

        let elsewhere = |id: (u64, u64)| match reached.binary_search_by_key(&id, |(id, _)| *id) {
            Ok(at) if reached[at].1 => Elsewhere::Reached,
            Ok(_) => Elsewhere::NotADirectory,
            Err(_) => Elsewhere::Lost,
        };
        let mut refused: Vec<Refused<(u64, u64)>> = Vec::new();
        let forest = Forest::grow(survey.strays, &elsewhere, &mut |name| refused.push(name));
        for name in refused {
            self.volume.pass(ReadError::OwnName {
                tree: name.id.0,
                inode: name.id.1,
                directory: name.directory.1,
                name: name.name,
                fault: name.why.said(),
            })?;
        }
        let counts = (survey.held, survey.unlinked);
        Ok(Unreached::new(self, forest, counts))
    }

    /// Each place subvolume `id` records that it is linked at: the subvolume and the directory
    /// holding its entry, and its name there. The record is the subvolume's own, a
    /// `ROOT_BACKREF` in the root tree (documented), and it is read whether or not the entry it
    /// names does: an entry in a block that does not read is what leaves the subvolume with no
    /// path. A record that does not read or does not frame gives nothing.
    fn linked_at(&mut self, id: u64) -> Result<Names, ReadError> {
        let root_tree = self.volume.root_tree();
        let from = DiskKey::first_of(id, ItemType::ROOT_BACKREF);
        let until = DiskKey::new(id, ItemType::ROOT_BACKREF, u64::MAX);
        let mut links = Vec::new();
        let read =
            self.volume
                .tree(root_tree)
                .for_each_placed_until((from, until), |key, data, _| {
                    if key.objectid != id || key.kind != ItemType::ROOT_BACKREF {
                        return false;
                    }
                    let _ = for_each_packed::<RootRef, _>(data, |head, name| {
                        links.push(((key.offset, head.dirid), name.to_vec()));
                        true
                    });
                    true
                });
        match read {
            Err(fault) if Anomaly::of(&fault).is_source_failure() => Err(fault),
            _ => Ok(links),
        }
    }

    /// Each inode a walk of the filesystem reaches, ascending, with whether it is a directory.
    /// None where nothing leads to the root directory, which a lenient read goes on past.
    fn reached(&mut self) -> Result<Reached, ReadError> {
        let mut reached = Vec::new();
        match self.root() {
            Ok(_) => {}
            Err(fault @ ReadError::MissingInode { .. }) => {
                self.volume.pass(fault)?;
                return Ok(reached);
            }
            Err(lost) if self.volume.passes_lost(&lost) => {
                let anomaly = Anomaly::of(&lost);
                let detail = format!(
                    "{}; the root directory's inode is in it, so no path reaches a file",
                    anomaly.detail
                );
                self.volume.note(&Anomaly { detail, ..anomaly });
                return Ok(reached);
            }
            Err(other) => return Err(other),
        }
        self.walk_with::<ReadError, _>(|_, entry| {
            let node = entry.node;
            if !node.stub {
                reached.push(((node.tree, node.inode), node.is_dir()));
            }
            Ok(())
        })?;
        reached.sort_unstable();
        reached.dedup();
        Ok(reached)
    }

    /// Add to `survey` the inodes of one subvolume's tree that are not among `reached`, each
    /// with the names it records of itself.
    fn survey(
        &mut self,
        (tree, root, _): (u64, TreeRoot, u64),
        reached: &[((u64, u64), bool)],
        survey: &mut Survey,
    ) -> Result<(), ReadError> {
        let said = |block: &str| {
            format!(
                "{}: {block}, so an inode among them that no path reaches is not found",
                tree_name(tree)
            )
        };
        let bad = self.volume.asked();
        // The inode whose records the pass is among, where it is one no path reaches.
        let mut among: Option<u64> = None;
        self.volume
            .tree(root)
            .for_each_placed_of_all(&said, |key, data, place| {
                let inode = key.objectid;
                match key.kind {
                    ItemType::INODE_ITEM => {
                        among = None;
                        if !(objectid::FIRST_FREE..=objectid::LAST_FREE).contains(&inode) {
                            return true;
                        }
                        let item = match InodeItem::read_from(data) {
                            Ok(item) => item,
                            Err(fault) => {
                                survey.faults.push(fault.into());
                                return true;
                            }
                        };
                        if item.nlink == 0 {
                            survey.unlinked += 1;
                            return true;
                        }
                        survey.held += 1;
                        let id = (tree, inode);
                        if reached.binary_search_by_key(&id, |(id, _)| *id).is_ok() {
                            return true;
                        }
                        let directory = item.mode_type() == MODE_DIR;
                        let met: Vec<_> = bad.within(place.at, data.len() as u64).collect();
                        if !met.is_empty() {
                            survey.listed.push((id, directory, met));
                        }
                        survey.strays.push(Stray {
                            id,
                            directory,
                            names: Vec::new(),
                        });
                        survey.kept += 1;
                        among = Some(inode);
                    }
                    // A record that does not frame gives the names ahead of the fault.
                    ItemType::INODE_REF if among == Some(inode) => {
                        let names = &mut survey.strays.last_mut().expect("the inode").names;
                        let had = names.len();
                        let _ = for_each_packed::<InodeRef, _>(data, |_, name| {
                            names.push(((tree, key.offset), name.to_vec()));
                            true
                        });
                        survey.kept += names.len() - had;
                    }
                    ItemType::INODE_EXTREF if among == Some(inode) => {
                        let names = &mut survey.strays.last_mut().expect("the inode").names;
                        let had = names.len();
                        let _ = for_each_packed::<InodeExtref, _>(data, |head, name| {
                            names.push(((tree, head.parent_objectid), name.to_vec()));
                            true
                        });
                        survey.kept += names.len() - had;
                    }
                    _ => {}
                }
                survey.kept <= survey.cap
            })
    }
}

impl<R: Read + Seek> Sealed for Reader<R> {}

impl<R: Read + Seek> SelfNamed for Reader<R> {
    type Id = (u64, u64);

    const FAMILY: Family = Family::Btrfs;

    fn top_name((tree, inode): (u64, u64)) -> Vec<u8> {
        if tree == objectid::FS_TREE {
            format!("#{inode}").into_bytes()
        } else {
            format!("#{tree}:{inode}").into_bytes()
        }
    }

    fn id_of(node: &Node) -> (u64, u64) {
        (node.tree, node.inode)
    }

    fn holds_names(node: &Node) -> bool {
        node.is_dir() && !node.stub
    }

    fn has_more_names(node: &Node) -> bool {
        !node.is_dir() && node.item.nlink > 1
    }

    fn stray(&mut self, (tree, inode): (u64, u64), path: &[u8]) -> Result<Option<Node>, TreeError> {
        match self.inode_reached(tree, inode, Some(path)) {
            Ok(node) => {
                if let Some(fault) = typeless(&node) {
                    self.pass_at(fault, path)?;
                }
                Ok(Some(node))
            }
            Err(fault) => {
                self.pass_over(fault, path, false)?;
                Ok(None)
            }
        }
    }

    fn shown(&mut self, path: &[u8], node: &Node) -> Result<Option<NodeKind>, TreeError> {
        Ok(self.shown_at(path, node)?)
    }

    fn walk_cap(&self) -> usize {
        self.limits().max_walk_entries
    }

    fn account(&mut self) -> &mut PassedDeviations {
        self.volume.passed_deviations_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::forge::{
        FS_TREE_AT, Forge, ROOT_DIR, entry, fs_tree, inline_extent, inode_item, inode_ref,
        root_item,
    };
    use crate::btrfs::ondisk::DirEntryType;
    use crate::tree::FsTree;
    use crate::unreached::UnreachedKind;
    use crate::{Limits, OpenOptions, ReadPolicy};

    const DIR: u32 = MODE_DIR | 0o755;
    const FILE: u32 = 0o100_644;

    /// A filesystem whose root holds one file, with `others` beside them in its tree: inodes no
    /// entry leads to.
    fn a_filesystem_with(others: Vec<(DiskKey, Vec<u8>)>) -> Forge {
        let inode = |number| DiskKey::new(number, ItemType::INODE_ITEM, 0);
        let mut items = vec![
            (inode(ROOT_DIR), inode_item(DIR, 0, 1)),
            (inode(257), inode_item(FILE, 2, 1)),
            (
                DiskKey::new(257, ItemType::EXTENT_DATA, 0),
                inline_extent(b"hi"),
            ),
        ];
        items.extend(entry(
            ROOT_DIR,
            2,
            b"kept",
            inode(257),
            DirEntryType::RegFile,
        ));
        items.extend(others);
        let mut forge = Forge::new();
        forge.block(FS_TREE_AT, &fs_tree(FS_TREE_AT, objectid::FS_TREE, items));
        forge.root_leaf(&[(
            DiskKey::new(objectid::FS_TREE, ItemType::ROOT_ITEM, 0),
            root_item(FS_TREE_AT, 0, ROOT_DIR),
        )]);
        forge
    }

    /// An inode numbered `number`, of `mode`, holding `content`, with `links` links.
    fn an_inode(number: u64, mode: u32, links: u32, content: &[u8]) -> Vec<(DiskKey, Vec<u8>)> {
        let mut items = vec![(
            DiskKey::new(number, ItemType::INODE_ITEM, 0),
            inode_item(mode, content.len() as u64, links),
        )];
        if mode != DIR {
            let at = DiskKey::new(number, ItemType::EXTENT_DATA, 0);
            items.push((at, inline_extent(content)));
        }
        items
    }

    /// The record of `name` as the name inode `number` has in directory `dir`.
    fn named(number: u64, dir: u64, name: &[u8]) -> (DiskKey, Vec<u8>) {
        let at = DiskKey::new(number, ItemType::INODE_REF, dir);
        (at, inode_ref(7, name))
    }

    /// The same, as the record an inode with many names keeps of one.
    fn named_apart(number: u64, dir: u64, name: &[u8]) -> (DiskKey, Vec<u8>) {
        let mut record = vec![0u8; InodeExtref::SIZE];
        InodeExtref {
            parent_objectid: dir,
            index: 9,
            name_len: name.len() as u16,
        }
        .write_to(&mut record);
        record.extend_from_slice(name);
        let hash = crate::btrfs::ondisk::extref_hash(dir, name);
        (DiskKey::new(number, ItemType::INODE_EXTREF, hash), record)
    }

    fn open(forge: &Forge, policy: ReadPolicy) -> Reader<crate::btrfs::forge::Sparse> {
        let options = OpenOptions::new().policy(policy);
        Reader::open_with(forge.source(), &options).expect("it opens")
    }

    /// Every path of the tree of what no path reaches in `reader`'s filesystem.
    fn paths<R: Read + Seek>(tree: &mut Unreached<'_, R>) -> Vec<String> {
        let mut out = Vec::new();
        tree.walk_tree::<TreeError, _>(|_, entry| {
            out.push(String::from_utf8_lossy(&entry.path).into_owned());
            Ok(())
        })
        .expect("a walk");
        out
    }

    #[test]
    fn an_inode_no_entry_leads_to_is_placed_by_the_names_it_records() {
        let mut others = Vec::new();
        // A directory in the root, a file in it, and a file with a name in each of two
        // directories, one of which is not there.
        others.extend(an_inode(300, DIR, 1, b""));
        others.push(named(300, ROOT_DIR, b"lost"));
        others.extend(an_inode(301, FILE, 1, b"one"));
        others.push(named(301, 300, b"inside"));
        others.extend(an_inode(302, FILE, 2, b"two"));
        others.push(named(302, 300, b"here"));
        others.push(named_apart(302, 400, b"and there"));
        // One that records no name, and one with no link.
        others.extend(an_inode(303, FILE, 1, b"three"));
        others.extend(an_inode(304, FILE, 0, b"gone"));
        let forge = a_filesystem_with(others);

        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let mut reader = open(&forge, policy);
            let mut tree = reader.unreached().expect("the tree");
            let tops: Vec<_> = tree.tops().iter().map(|top| (top.id, top.kind)).collect();
            assert_eq!(
                tops,
                [
                    ((5, ROOT_DIR), UnreachedKind::ReachedDirectory),
                    ((5, 303), UnreachedKind::Nameless),
                    ((5, 400), UnreachedKind::LostDirectory),
                ]
            );
            // The root, the file a path reaches, and the four no path does.
            assert_eq!((tree.held(), tree.unlinked()), (6, 1));
            assert_eq!(
                paths(&mut tree),
                [
                    "",
                    "/#256",
                    "/#256/lost",
                    "/#256/lost/here",
                    "/#256/lost/inside",
                    "/#303",
                    "/#400",
                    "/#400/and there",
                ]
            );
            let inside = tree.find(b"/#256/lost/inside").expect("a path");
            let mut content = [0u8; 8];
            let read = tree.read_bytes(&inside.node, 0, &mut content);
            assert_eq!(&content[..read.expect("a read")], b"one");
            // The two names of one file are one file.
            let mut shared = Vec::new();
            tree.walk_tree::<TreeError, _>(|_, entry| {
                shared.extend(entry.shared.map(|id| (entry.path, id)));
                Ok(())
            })
            .expect("a walk");
            let shared: Vec<_> = shared.iter().map(|(path, id)| (&path[..], *id)).collect();
            assert_eq!(
                shared,
                [(&b"/#256/lost/here"[..], 0), (&b"/#400/and there"[..], 0)]
            );
            assert!(tree.find(b"/#256/kept").is_err(), "a path reaches it");
            assert!(reader.passed_deviations().findings().is_empty());
        }
    }

    #[test]
    fn a_name_the_tree_cannot_give_is_refused_strictly_and_passed_leniently() {
        let mut others = an_inode(300, FILE, 1, b"one");
        others.push(named(300, 257, b"below a file"));
        let forge = a_filesystem_with(others);
        let refused = open(&forge, ReadPolicy::Strict).unreached().map(|_| ());
        let Err(ReadError::OwnName { inode, fault, .. }) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!((inode, fault), (300, "which is not a directory"));

        let mut reader = open(&forge, ReadPolicy::Lenient);
        let mut tree = reader.unreached().expect("the tree");
        assert_eq!(paths(&mut tree), ["", "/#300"]);
        let said: Vec<_> = reader.passed_deviations().findings().to_vec();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].detail.contains("records the name below a file"),
            "{said:?}"
        );
    }

    #[test]
    fn more_inodes_and_names_than_the_bounds_allow_are_refused() {
        let mut others = Vec::new();
        for number in 300..310 {
            others.extend(an_inode(number, FILE, 1, b"x"));
            others.push(named(number, ROOT_DIR, format!("n{number}").as_bytes()));
        }
        let forge = a_filesystem_with(others);
        let read = |most: usize| {
            let options = OpenOptions::new().limits(Limits::new().max_walk_entries(most));
            let mut reader = Reader::open_with(forge.source(), &options).expect("it opens");
            reader.unreached().map(|tree| tree.tops().len())
        };
        // Ten inodes and a name each.
        assert!(matches!(read(20), Ok(1)));
        let refused = read(19);
        assert!(
            matches!(refused, Err(ReadError::WalkTooLarge { limit: 19 })),
            "{refused:?}"
        );
    }
}
