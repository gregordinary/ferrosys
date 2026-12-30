//! The files of an APFS volume that no path reaches, as a tree of their own.
//!
//! A node of the volume's file-system tree that does not read takes the records in it and
//! leaves the rest. Where the records were a directory's inode, or its names, the files that
//! were in the directory are where they were and no path leads to them. Each of their inodes
//! still records the directory it is in, and its name there in an extended field (Apple File
//! System Reference, the inode's `parent_id` and its name field). A file with more names than
//! one keeps a sibling record of each. So this module reads every inode of the tree, takes the
//! ones a walk of the volume does not reach, and places each by what it records of itself.
//!
//! # What counts as an inode
//!
//! An inode record that reads, in a node that reads, numbered as an ordinary file is. The
//! numbers below that are the format's own. An inode that records the private directory as
//! its own is a file deleted while it was open, which that directory holds until the volume
//! is done with it: it and what is below it are counted apart.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};

use crate::finding::{Family, PassedDeviations};
use crate::tree::{NodeKind, TreeError};
use crate::unreached::{Elsewhere, Forest, Refused, Sealed, SelfNamed, Stray};

use super::{
    InodeValue, KeyHeader, MODE_DIR, MODE_TYPE, Node, ReadError, Reader, SiblingLink, Taken, btree,
    classify, extended_fields, field, inode_field, inode_number, leads_nowhere, record_kind,
};

/// The files of an APFS volume that no path from its root reaches, as a tree.
///
/// Built by [`Reader::unreached`]. An inode is told from every other by its number.
pub type Unreached<'r, R> = crate::unreached::Unreached<'r, Reader<R>>;

/// A node of an [`Unreached`] tree: its root, a directory standing for one that is not in the
/// tree, or an inode.
pub type UnreachedNode = crate::unreached::Node<Node, u64>;

/// One name the root of an [`Unreached`] tree holds: the number of the directory it stands for
/// or the inode it is, and which of those.
pub type UnreachedTop = crate::unreached::Top<u64>;

/// What a pass over the file-system tree gathers of the inodes no path reaches.
#[derive(Default)]
struct Survey {
    strays: Vec<Stray<u64>>,
    /// The strays read from bytes the reader was told are bad, each with whether it is a
    /// directory and the ranges met.
    listed: Vec<(u64, bool, Vec<crate::BadRange>)>,
    /// The inode records that do not parse, each with its inode.
    faults: Vec<(u64, String)>,
    /// The inodes and names kept so far.
    kept: usize,
    held: u64,
}

impl<R: Read + Seek> Reader<R> {
    /// The inodes that no path from the root reaches, as a tree.
    ///
    /// Walks the volume as [`walk_with`](Self::walk_with) does, then reads every record of its
    /// file-system tree once. A lenient reader goes on past each node that does not read, as a
    /// walk does, and keeps it among the deviations it passed. Where nothing leads to the root
    /// directory, no path reaches anything, and the tree holds every inode that reads: none,
    /// where it is the top node of the tree that does not read.
    ///
    /// A file deleted while it was open is not in the tree: [`Unreached::unlinked`] counts
    /// those. A reader of a snapshot gives the tree of the snapshot.
    ///
    /// A volume keeps no checksum of a file's content, so nothing here says whether a file's
    /// blocks hold what it was written with.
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
        // The walk has said, of each node it went on past, whose records the node held.
        let once = self.container.say_lost_once(true);
        let survey = self.survey(&reached, cap);
        self.container.say_lost_once(once);
        let mut survey = match survey {
            // The top of the tree does not read, and every inode is found through it.
            Err(lost) if self.container.passes_lost(&lost) => {
                self.container.pass_lost_top(&lost);
                Survey::default()
            }
            survey => survey?,
        };
        if survey.kept > cap {
            return Err(ReadError::WalkTooLarge { limit: cap });
        }
        for (inode, fault) in std::mem::take(&mut survey.faults) {
            let err = ReadError::BadRecord {
                id: inode,
                kind: record_kind::INODE,
                fault,
            };
            self.container.pass(classify(&err).1, Some(inode), err)?;
        }
        for (inode, directory, met) in std::mem::take(&mut survey.listed) {
            self.hold_record_of(inode, super::INODE, &met, None, directory)?;
        }
        let unlinked = leave_out_private(&mut survey.strays);
        let held = survey.held - unlinked;

        let elsewhere = |id: u64| match reached.binary_search_by_key(&id, |(id, _)| *id) {
            Ok(at) if reached[at].1 => Elsewhere::Reached,
            Ok(_) => Elsewhere::NotADirectory,
            Err(_) => Elsewhere::Lost,
        };
        let mut refused: Vec<Refused<u64>> = Vec::new();
        let forest = Forest::grow(survey.strays, &elsewhere, &mut |name| refused.push(name));
        for name in refused {
            let err = ReadError::OwnName {
                inode: name.id,
                directory: name.directory,
                name: name.name,
                fault: name.why.said(),
            };
            self.container.pass(classify(&err).1, Some(name.id), err)?;
        }
        Ok(Unreached::new(self, forest, (held, unlinked)))
    }

    /// Each inode a walk of the volume reaches, ascending, with whether it is a directory. None
    /// where nothing leads to the root directory, which a lenient read goes on past.
    fn reached(&mut self) -> Result<Vec<(u64, bool)>, ReadError> {
        let mut reached = Vec::new();
        match self.root() {
            Ok(_) => {}
            Err(fault) if leads_nowhere(&fault) => {
                let severity = classify(&fault).1;
                self.container
                    .pass(severity, Some(inode_number::ROOT), fault)?;
                return Ok(reached);
            }
            Err(lost) if self.container.passes_lost(&lost) => {
                self.container.pass_lost_root(inode_number::ROOT, &lost);
                return Ok(reached);
            }
            Err(other) => return Err(other),
        }
        self.walk_with::<ReadError, _>(|_, entry| {
            reached.push((entry.node.inode, entry.node.is_dir()));
            Ok(())
        })?;
        reached.sort_unstable();
        reached.dedup();
        Ok(reached)
    }

    /// The inodes of the file-system tree that are not among `reached`, each with the names it
    /// records of itself, as far as `cap` of them.
    fn survey(&mut self, reached: &[(u64, bool)], cap: usize) -> Result<Survey, ReadError> {
        let mut survey = Survey::default();
        let tree = self.fs_tree;
        let every: btree::Target<'_> = &|_| Ok(Ordering::Greater);
        let said = |node: &str| {
            format!("{node}, so an inode among them that no path reaches is not found")
        };
        let within = btree::Within {
            until: (u64::MAX, u8::MAX),
            inode: None,
            said: &said,
        };
        let asked = self.container.asked();
        // The inode whose records the pass is among, where it is one no path reaches.
        let mut among: Option<u64> = None;
        btree::for_each_placed_within(
            &mut self.container,
            &tree,
            every,
            &within,
            usize::MAX,
            &mut |key, value, place| {
                let header = KeyHeader::read_from(key)?;
                let inode = header.id;
                match header.kind {
                    record_kind::INODE => {
                        among = None;
                        if inode < inode_number::FIRST_USER {
                            return Ok(Taken::More);
                        }
                        let record = match InodeValue::read_from(value) {
                            Ok(record) => record,
                            Err(fault) => {
                                survey.faults.push((inode, fault.to_string()));
                                return Ok(Taken::More);
                            }
                        };
                        survey.held += 1;
                        if reached.binary_search_by_key(&inode, |(id, _)| *id).is_ok() {
                            return Ok(Taken::More);
                        }
                        let directory = record.mode & MODE_TYPE == MODE_DIR;
                        let met = asked.record(place);
                        if !met.is_empty() {
                            survey.listed.push((inode, directory, met));
                        }
                        // The name the inode records, without its terminator. A record whose
                        // fields do not frame records none.
                        let fields = extended_fields(&value[InodeValue::SIZE..]);
                        let name = fields
                            .ok()
                            .and_then(|fields| field(&fields, inode_field::NAME))
                            .and_then(|name| name.split_last())
                            .filter(|(end, _)| **end == 0)
                            .map(|(_, name)| (record.parent_id, name.to_vec()));
                        survey.kept += 1 + usize::from(name.is_some());
                        survey.strays.push(Stray {
                            id: inode,
                            directory,
                            names: name.into_iter().collect(),
                        });
                        among = Some(inode);
                    }
                    // A record that does not frame is one a scan reports.
                    record_kind::SIBLING_LINK if among == Some(inode) => {
                        if let Ok(link) = SiblingLink::read_from(key, value) {
                            let names = &mut survey.strays.last_mut().expect("the inode").names;
                            let name = (link.parent_id, link.name.to_vec());
                            if !names.contains(&name) {
                                names.push(name);
                                survey.kept += 1;
                            }
                        }
                    }
                    _ => {}
                }
                Ok(if survey.kept <= cap {
                    Taken::More
                } else {
                    Taken::Last
                })
            },
        )?;
        Ok(survey)
    }
}

/// Take out of `strays` each inode the private directory holds, with what is below it, and
/// answer how many were taken: the names an inode records there are dropped, and an inode
/// left with none that had one is out.
fn leave_out_private(strays: &mut Vec<Stray<u64>>) -> u64 {
    let mut named_in: HashMap<u64, Vec<usize>> = HashMap::new();
    for (at, stray) in strays.iter().enumerate() {
        for (directory, _) in &stray.names {
            named_in.entry(*directory).or_default().push(at);
        }
    }
    let mut out: HashSet<usize> = HashSet::new();
    let mut hidden = vec![inode_number::PRIVATE];
    while let Some(directory) = hidden.pop() {
        for &at in named_in.get(&directory).map_or(&[][..], Vec::as_slice) {
            let stray = &mut strays[at];
            stray.names.retain(|(named, _)| *named != directory);
            if stray.names.is_empty() && out.insert(at) && stray.directory {
                hidden.push(stray.id);
            }
        }
    }
    let mut at = 0..;
    strays.retain(|_| at.next().is_some_and(|at| !out.contains(&at)));
    out.len() as u64
}

impl<R: Read + Seek> Sealed for Reader<R> {}

impl<R: Read + Seek> SelfNamed for Reader<R> {
    type Id = u64;

    const FAMILY: Family = Family::Apfs;

    fn top_name(inode: u64) -> Vec<u8> {
        format!("#{inode}").into_bytes()
    }

    fn id_of(node: &Node) -> u64 {
        node.inode
    }

    fn holds_names(node: &Node) -> bool {
        node.is_dir()
    }

    fn has_more_names(node: &Node) -> bool {
        !node.is_dir() && node.links() > 1
    }

    fn stray(&mut self, inode: u64, path: &[u8]) -> Result<Option<Node>, TreeError> {
        match self.inode_reached(inode, Some(path)) {
            Ok(node) => Ok(Some(node)),
            Err(err) if leads_nowhere(&err) => {
                let severity = classify(&err).1;
                self.container
                    .pass_named(severity, Some(inode), err, path)?;
                Ok(None)
            }
            Err(err) if self.container.passes_lost(&err) => {
                self.container
                    .pass_lost_name(Some(inode), &err, (path, false));
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    }

    fn shown(&mut self, _: &[u8], node: &Node) -> Result<Option<NodeKind>, TreeError> {
        Ok(Some(self.kind(node)?))
    }

    fn walk_cap(&self) -> usize {
        self.limits().max_walk_entries
    }

    fn account(&mut self) -> &mut PassedDeviations {
        self.container.passed_deviations_mut()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::apfs::OpenOptions;
    use crate::apfs::forge::{self, Forge};
    use crate::tree::FsTree;
    use crate::unreached::UnreachedKind;
    use crate::{Limits, ReadPolicy};

    const DIR: u16 = 0o040_755;
    const FILE: u16 = 0o100_644;

    /// An inode record of `id`, of `mode`, recording `name` in directory `parent`, or no name.
    fn an_inode(id: u64, parent: u64, mode: u16, name: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
        let fields: Vec<(u8, Vec<u8>)> = name
            .map(|name| (inode_field::NAME, [name, &[0]].concat()))
            .into_iter()
            .collect();
        forge::inode(id, parent, mode, id, None, &fields)
    }

    fn open(forge: &Forge, limits: Limits, policy: ReadPolicy) -> Reader<Cursor<Vec<u8>>> {
        let common = crate::OpenOptions::new().policy(policy).limits(limits);
        Reader::open_with(forge.cursor(), &OpenOptions::new().common(common)).expect("it opens")
    }

    /// Every path of the tree of what no path reaches in a volume.
    fn paths(tree: &mut Unreached<'_, Cursor<Vec<u8>>>) -> Vec<String> {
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
        let mut forge = Forge::populated();
        // A directory in the root and a file in it.
        forge.add(an_inode(300, inode_number::ROOT, DIR, Some(b"lost")));
        forge.add(an_inode(301, 300, FILE, Some(b"inside")));
        // A file with a name in each of two directories, one of which is not there.
        forge.add(an_inode(302, 300, FILE, Some(b"here")));
        for (sibling, parent, name) in [(1, 300, &b"here"[..]), (2, 400, b"and there")] {
            let link = SiblingLink {
                sibling_id: sibling,
                parent_id: parent,
                name,
            };
            forge.add(link.to_record(302));
        }
        // One that records no name, and one whose name does not end.
        forge.add(an_inode(303, 300, FILE, None));
        let unended = [(inode_field::NAME, b"no end".to_vec())];
        forge.add(forge::inode(307, 300, FILE, 307, None, &unended));
        // What the private directory holds, and what is below that.
        forge.add(an_inode(
            304,
            inode_number::PRIVATE,
            FILE,
            Some(b"0x130-dead"),
        ));
        forge.add(an_inode(
            305,
            inode_number::PRIVATE,
            DIR,
            Some(b"0x131-dead"),
        ));
        forge.add(an_inode(306, 305, FILE, Some(b"below")));
        forge.settle();

        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let mut reader = open(&forge, Limits::new(), policy);
            let mut walked: Vec<u64> = reader
                .walk()
                .expect("a walk")
                .iter()
                .map(|e| e.node.inode)
                .collect();
            walked.retain(|inode| *inode >= inode_number::FIRST_USER);
            walked.sort_unstable();
            walked.dedup();
            let mut tree = reader.unreached().expect("the tree");
            let tops: Vec<_> = tree.tops().iter().map(|top| (top.id, top.kind)).collect();
            assert_eq!(
                tops,
                [
                    (2, UnreachedKind::ReachedDirectory),
                    (303, UnreachedKind::Nameless),
                    (307, UnreachedKind::Nameless),
                    (400, UnreachedKind::LostDirectory),
                ]
            );
            assert_eq!((tree.held(), tree.unlinked()), (walked.len() as u64 + 5, 3));
            assert_eq!(
                paths(&mut tree),
                [
                    "",
                    "/#2",
                    "/#2/lost",
                    "/#2/lost/here",
                    "/#2/lost/inside",
                    "/#303",
                    "/#307",
                    "/#400",
                    "/#400/and there",
                ]
            );
            let here = tree.find(b"/#400/and there").expect("a path");
            assert_eq!(here.node.inode().map(|node| node.inode), Some(302));
            assert!(reader.passed_deviations().findings().is_empty());
        }
    }

    #[test]
    fn a_name_the_tree_cannot_give_is_refused_strictly_and_passed_leniently() {
        let mut forge = Forge::populated();
        forge.add(an_inode(300, inode_number::ROOT, FILE, Some(b"a")));
        forge.add(an_inode(301, inode_number::ROOT, FILE, Some(b"a")));
        forge.settle();
        let refused = open(&forge, Limits::new(), ReadPolicy::Strict)
            .unreached()
            .map(|_| ());
        let Err(ReadError::OwnName { inode, fault, .. }) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(
            (inode, fault),
            (301, "which another inode records there as well")
        );

        let mut reader = open(&forge, Limits::new(), ReadPolicy::Lenient);
        let mut tree = reader.unreached().expect("the tree");
        assert_eq!(paths(&mut tree), ["", "/#2", "/#2/a", "/#301"]);
        let said: Vec<_> = reader.passed_deviations().findings().to_vec();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].detail.contains("inode 301 records the name a"),
            "{said:?}"
        );
    }

    #[test]
    fn more_inodes_and_names_than_the_bounds_allow_are_refused() {
        let mut forge = Forge::populated();
        let names = open(&forge, Limits::new(), ReadPolicy::Strict)
            .walk()
            .expect("a walk")
            .len();
        for id in 0..names as u64 {
            let name = format!("n{id}");
            forge.add(an_inode(
                300 + id,
                inode_number::ROOT,
                FILE,
                Some(name.as_bytes()),
            ));
        }
        forge.settle();
        let read = |most: usize| {
            let limits = Limits::new().max_walk_entries(most);
            let mut reader = open(&forge, limits, ReadPolicy::Strict);
            reader.unreached().map(|tree| tree.tops().len())
        };
        // An inode and a name for each.
        assert!(matches!(read(2 * names), Ok(1)));
        let refused = read(2 * names - 1);
        let limit = 2 * names - 1;
        assert!(
            matches!(refused, Err(ReadError::WalkTooLarge { limit: at }) if at == limit),
            "{refused:?}"
        );
    }
}
