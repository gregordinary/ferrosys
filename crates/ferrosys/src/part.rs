//! A chosen part of a tree: which paths a walk hands out, and the paths a person writes made
//! into those.
//!
//! [`TreePart`] is the answer a walk asks for, of each path it is about to reach. It holds paths
//! as a walk gives them: every component as its directory stores it, and none of them a
//! symbolic link that is passed through. `choose` makes one from paths written any way a
//! lookup takes them, by finding each. A path through a link is followed, so what is chosen is
//! the file where it is and every link on the way to it, and a tree written out from the part
//! has the file at the path it was asked for by.
//!
//! [`FsTree::keep_to`](crate::FsTree::keep_to) is what holds a reader's walks to a part.

use std::collections::HashMap;
use std::sync::Arc;

use crate::tree::TreeError;

// Finding a path is the shared resolution, which is compiled where a family is.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
mod choose;
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub use choose::choose;

/// Part of a tree: some of its paths, with all that is below each and every directory above it.
///
/// A clone shares what it holds, so it costs a count.
///
/// ```
/// let part = ferrosys::TreePart::new(["/etc/ssh", "/var/log/syslog"]);
/// assert!(part.takes(b"/etc/ssh/sshd_config"));
/// assert!(part.takes(b"/var/log"));
/// assert!(!part.takes(b"/var/log/auth.log"));
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreePart(Arc<Branches>);

/// The components of the paths a part holds, each beside those below it. The root is the first.
#[derive(PartialEq, Eq, Debug)]
struct Branches(Vec<Branch>);

/// One component of a path a part holds.
#[derive(Default, PartialEq, Eq, Debug)]
struct Branch {
    /// Whether the part holds everything below it.
    whole: bool,
    /// Where each component below it is, where it is not whole.
    below: HashMap<Box<[u8]>, usize>,
}

impl Branches {
    /// The root, and nothing below it.
    fn new() -> Self {
        Self(vec![Branch::default()])
    }

    /// Hold `path`, and all that is below it.
    fn add(&mut self, path: &[u8]) {
        let mut at = 0;
        for name in crate::path::canonical_parts(path) {
            if self.0[at].whole {
                return;
            }
            at = match self.0[at].below.get(name) {
                Some(&next) => next,
                None => {
                    let next = self.0.len();
                    self.0.push(Branch::default());
                    self.0[at].below.insert(Box::from(name), next);
                    next
                }
            };
        }
        self.0[at] = Branch {
            whole: true,
            below: HashMap::new(),
        };
    }
}

impl TreePart {
    /// The part holding each of `paths`, as [`TreeEntry::path`](crate::TreeEntry::path) gives
    /// one: from the root, each component byte for byte as its directory stores it. A path the
    /// tree does not hold brings the directories above it that the tree does.
    ///
    /// No path is a part of the root alone.
    pub fn new(paths: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Self {
        let mut branches = Branches::new();
        for path in paths {
            branches.add(path.as_ref());
        }
        Self(Arc::new(branches))
    }

    /// Whether the part takes in `path`: it is one the part was made of, or is below one or
    /// above one.
    #[must_use]
    pub fn takes(&self, path: &[u8]) -> bool {
        let branches = &self.0.0;
        let mut at = &branches[0];
        for name in crate::path::canonical_parts(path) {
            if at.whole {
                return true;
            }
            match at.below.get(name) {
                Some(&next) => at = &branches[next],
                None => return false,
            }
        }
        true
    }
}

/// What `choose` made of the paths it was given.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Chosen {
    /// The part of the tree they come to, for [`FsTree::keep_to`](crate::FsTree::keep_to).
    pub part: TreePart,
    /// Each of them in the order given, and what it names.
    pub paths: Vec<ChosenPath>,
}

/// One path `choose` was given, and what it names.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ChosenPath {
    /// The path, as it was given.
    pub path: Vec<u8>,
    /// Where each symbolic link the path goes through is, one at its end included, in the order
    /// it goes through them. The part holds each. Empty for a path that names nothing.
    pub links: Vec<Vec<u8>>,
    /// What the path names.
    pub found: Found,
}

/// What a path `choose` was given names.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Found {
    /// What is at this path, which goes through no link: empty for the root, as a walk has it.
    At(Vec<u8>),
    /// A symbolic link that leads to nothing the tree holds. The part holds the link.
    Dangling,
    /// Nothing. The part holds nothing for it.
    #[non_exhaustive]
    Absent {
        /// Whether the reads that looked for it went on past a deviation from the format, so it
        /// may be a name the damage took.
        read_past: bool,
    },
    /// Not known: what the path goes through did not read, for this reason. The part holds the
    /// place that did not, and what is below it, so a walk gives what there is.
    Unread(TreeError),
}

#[cfg(test)]
mod tests {
    use super::TreePart;

    #[test]
    fn a_part_takes_in_what_is_below_a_path_and_what_is_above_it() {
        let part = TreePart::new(["/a/b", "/a/c/d", "//e/./"]);
        for held in ["", "/", "/a", "/a/b", "/a/b/x/y", "/a/c", "/a/c/d", "/e/x"] {
            assert!(part.takes(held.as_bytes()), "{held}");
        }
        for left in ["/b", "/a/x", "/a/bb", "/a/c/x", "/a/c/dd", "/ee"] {
            assert!(!part.takes(left.as_bytes()), "{left}");
        }
    }

    #[test]
    fn a_path_below_one_that_is_whole_adds_nothing() {
        // In either order, and the same part either way.
        let after = TreePart::new(["/a", "/a/b"]);
        let before = TreePart::new(["/a/b", "/a"]);
        for part in [&after, &before] {
            assert!(part.takes(b"/a/c"));
            assert!(!part.takes(b"/b"));
        }
        let root = TreePart::new(["/a", "/"]);
        assert!(root.takes(b"/any/thing"));
    }

    #[test]
    fn no_path_is_the_root_alone() {
        let none = TreePart::new(std::iter::empty::<&[u8]>());
        assert!(none.takes(b""));
        assert!(!none.takes(b"/a"));
    }
}
