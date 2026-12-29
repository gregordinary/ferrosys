//! Finding the paths a person writes, and the part of the tree they come to.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::part::{Branches, Chosen, ChosenPath, Found, TreePart};
use crate::policy::MAX_PATH;
use crate::tree::{Child, FsTree, NodeKind, TreeError};

/// Find each of `paths` in `tree`, and the part of the tree they come to between them.
///
/// Each is resolved from the root as [`FsTree::find`] resolves one, by the family's own rule for
/// which names are the same and through symbolic links in every component. The part holds the
/// node a path ends at, all that is below it, and each link the path went through. So a path
/// ending at a link brings the link and what it leads to.
///
/// Finding a path reads the directories it goes through and nothing beside them.
///
/// # Errors
///
/// A [`TreeError::Io`] where the source fails and a [`TreeError::LimitExceeded`] where a bound
/// stops a read. What is wrong with the filesystem is that path's own answer, as
/// [`Found::Unread`], whether or not the reader is strict: a caller that reads strictly refuses
/// there.
///
/// ```
/// # #[cfg(feature = "ext")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// # use ferrosys::ext::{FormatOptions, Reader};
/// # use ferrosys::{EntryKind, Metadata, SourceEntry, Timestamp};
/// # let when = Timestamp::from_secs(1_700_000_000);
/// # let entry = |path: &str, kind| SourceEntry::new(path, kind, Metadata::new(0o755, when));
/// # let source = vec![
/// #     entry("/usr", EntryKind::Directory),
/// #     entry("/usr/bin", EntryKind::Directory),
/// #     entry("/usr/bin/sh", EntryKind::Fifo),
/// #     entry("/usr/bin/vi", EntryKind::Fifo),
/// #     entry("/bin", EntryKind::Symlink(b"usr/bin".to_vec())),
/// # ];
/// # let options = FormatOptions::new([7; 16], when, [9; 16]);
/// # let image = ferrosys::ext::format(source, 8 << 20, options)?.into_bytes();
/// use ferrosys::{Found, FsTree, TreeError, choose};
///
/// // An image where `/bin` is a link to `usr/bin`.
/// let mut reader = Reader::open(std::io::Cursor::new(image))?;
/// let chosen = choose(&mut reader, ["/bin/sh", "/etc/passwd"])?;
/// assert_eq!(chosen.paths[0].found, Found::At(b"/usr/bin/sh".to_vec()));
/// assert!(matches!(chosen.paths[1].found, Found::Absent { .. }));
///
/// // Every walk of the reader is of that part from here on.
/// reader.keep_to(Some(chosen.part))?;
/// let mut names = Vec::new();
/// reader.walk_tree::<TreeError, _>(|_, entry| {
///     names.push(String::from_utf8_lossy(&entry.path).into_owned());
///     Ok(())
/// })?;
/// assert_eq!(names, ["", "/bin", "/usr", "/usr/bin", "/usr/bin/sh"]);
/// # Ok(())
/// # }
/// # #[cfg(feature = "ext")]
/// # run().unwrap();
/// ```
pub fn choose<T: FsTree>(
    tree: &mut T,
    paths: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> Result<Chosen, TreeError> {
    let mut route = Route::new(tree)?;
    let mut branches = Branches::new();
    let mut out = Vec::new();
    for path in paths {
        let path = path.as_ref();
        let found = route.find(path)?;
        for link in &route.links {
            branches.add(link);
        }
        match &found {
            Found::At(path) => branches.add(path),
            Found::Unread(_) => branches.add(&route.reaching),
            Found::Dangling | Found::Absent { .. } => {}
        }
        out.push(ChosenPath {
            path: path.to_vec(),
            links: std::mem::take(&mut route.links),
            found,
        });
    }
    Ok(Chosen {
        part: TreePart(Arc::new(branches)),
        paths: out,
    })
}

/// The shared resolution over any [`FsTree`], keeping the path it goes by.
struct Route<'t, T: FsTree> {
    tree: &'t mut T,
    /// The root, and each directory and link found so far. The node a path ends at is the last
    /// of them until the next path is looked for.
    steps: Vec<Step<T::Node>>,
    /// Where in `steps` each directory and link is, by the directory it was looked for in and
    /// the name it was looked for by, so paths in one directory cost one resolution of it.
    known: HashMap<(usize, Vec<u8>), usize>,
    /// Where each link followed for this path is, once each.
    links: Vec<Vec<u8>>,
    /// The place being read, which is where a read that fails has failed.
    reaching: Vec<u8>,
    /// Which of `steps` was last looked in.
    looked_in: usize,
    /// Which of `steps` read only past a deviation, itself or a name of it.
    read_past: HashSet<usize>,
}

/// A node a resolution reached, and its path as a walk gives it.
struct Step<N> {
    path: Vec<u8>,
    kind: NodeKind,
    node: N,
}

impl<'t, T: FsTree> Route<'t, T> {
    fn new(tree: &'t mut T) -> Result<Self, TreeError> {
        let Child { kind, node, .. } = tree.find(b"/")?;
        Ok(Self {
            tree,
            steps: vec![Step {
                path: Vec::new(),
                kind,
                node,
            }],
            known: HashMap::new(),
            links: Vec::new(),
            reaching: Vec::new(),
            looked_in: 0,
            read_past: HashSet::new(),
        })
    }

    /// What `path` names, leaving the links it goes through in [`links`](Self::links).
    fn find(&mut self, path: &[u8]) -> Result<Found, TreeError> {
        // To the last component first, which says whether the tree holds the path at all, and
        // then through a link there. What a link leads to may be missing where the link is not.
        let mut reached = crate::resolve::drive(self, path, false);
        let mut dangling = false;
        if let Ok(at) = reached
            && self.steps[at].kind == NodeKind::Symlink
        {
            self.links.clear();
            reached = crate::resolve::drive(self, path, true);
            dangling = matches!(reached, Err(TreeError::NotFound { .. }));
        }
        let found = match reached {
            Ok(at) => Found::At(self.steps[at].path.clone()),
            Err(TreeError::NotFound { .. }) if dangling => Found::Dangling,
            Err(TreeError::NotFound { .. }) => {
                self.links.clear();
                Found::Absent {
                    read_past: self.read_past.contains(&self.looked_in),
                }
            }
            Err(
                e @ (TreeError::Malformed { .. }
                | TreeError::Unsupported { .. }
                | TreeError::BadRange { .. }),
            ) => Found::Unread(e),
            Err(e) => return Err(e),
        };
        // Nothing is looked for in a file, so it is not kept past the path that ends at it.
        let last = self.steps.last().map(|step| step.kind);
        if !matches!(last, Some(NodeKind::Directory | NodeKind::Symlink)) {
            self.steps.pop();
        }
        Ok(found)
    }
}

impl<T: FsTree> crate::resolve::Resolve for Route<'_, T> {
    type Ancestor = usize;
    type Node = usize;
    type Error = TreeError;

    fn root_node(&mut self) -> Result<usize, TreeError> {
        Ok(0)
    }

    fn ancestor_of(&self, node: &usize) -> usize {
        *node
    }

    fn node_at(&mut self, ancestor: usize) -> Result<usize, TreeError> {
        Ok(ancestor)
    }

    fn is_directory(&self, node: &usize) -> bool {
        self.steps[*node].kind == NodeKind::Directory
    }

    fn find_name(&mut self, dir: &usize, name: &[u8]) -> Result<Option<usize>, TreeError> {
        self.looked_in = *dir;
        let key = (*dir, name.to_vec());
        if let Some(&at) = self.known.get(&key) {
            return Ok(Some(at));
        }
        let holder = &self.steps[*dir];
        self.reaching = [&holder.path[..], b"/", name].concat();
        let met = self.tree.passed_deviations().met();
        let child = self.tree.child(&holder.node, name)?;
        let read_past = self.tree.passed_deviations().met() != met;
        if read_past {
            self.read_past.insert(*dir);
        }
        let Some(child) = child else {
            return Ok(None);
        };
        // By the name the directory stores, which is the one a walk makes the path of.
        let path = [&holder.path[..], b"/", &child.name].concat();
        let at = self.steps.len();
        if matches!(child.kind, NodeKind::Directory | NodeKind::Symlink) {
            if read_past {
                self.read_past.insert(at);
            }
            self.known.insert(key, at);
        }
        self.steps.push(Step {
            path,
            kind: child.kind,
            node: child.node,
        });
        Ok(Some(at))
    }

    fn read_link(&mut self, node: &usize, path: &[u8]) -> Result<Option<Vec<u8>>, TreeError> {
        let step = &self.steps[*node];
        if step.kind != NodeKind::Symlink {
            return Ok(None);
        }
        self.reaching.clone_from(&step.path);
        let target = self.tree.link_target(&step.node)?;
        if !self.links.contains(&step.path) {
            self.links.push(step.path.clone());
        }
        // Longer than a path can be, so it names nothing, as every family's own lookup has it.
        if target.len() > MAX_PATH {
            return Err(self.not_found(path));
        }
        Ok(Some(target))
    }

    fn not_found(&self, path: &[u8]) -> TreeError {
        TreeError::not_found(self.tree.family(), path)
    }

    fn not_a_directory(&self, _node: &usize, path: &[u8]) -> TreeError {
        self.not_found(path)
    }
}
