//! The depth-first walk every family's reader is driven by.
//!
//! Walking a filesystem tree is the same algorithm whatever the format: seed a frontier from
//! the root's children, pop a name, descend into it the first time its directory is reached,
//! push its children in reverse order so they pop in order, and yield each name once. What
//! differs between the families is three things and no more — what a family keeps of a name
//! on the frontier, what identifies a directory for the cycle check, and how a name's children
//! are read — and [`Walk`] is exactly those three.
//!
//! # The bounds are the reason this is one function
//!
//! A walk reads a tree it has no reason to trust, and three separate properties of the input
//! could make it run without end or without bound:
//!
//! - **A cycle.** Nothing in a directory entry says it does not point back up the tree, and a
//!   crafted image can say a directory is its own ancestor. Descending into a directory only
//!   the first time its identity is reached terminates that. Reaching one again is a tree no
//!   family here holds when it is sound, so the family judges it under its read policy as
//!   well: a strict read refuses the tree, and a lenient one passes the repeat over, bounded.
//! - **The frontier.** Each iteration may push a whole directory's worth of children, and
//!   distinct directories may map the same storage — so bounding only the names *popped*
//!   would leave the stack bounded by the cap times a directory's fan-out rather than by the
//!   cap. Every name pushed is a name this walk must yield, so a frontier already past what
//!   is left of the cap is a walk past it, reported before the memory is spent. And what each
//!   name pushed costs is its own bytes: the path of the directory that lists it is held
//!   once, shared by every name the directory lists, and joined to the name when it comes
//!   off the frontier — see [`Unjoined`].
//! - **Depth.** An explicit stack rather than recursion, so a tree nested arbitrarily deep is
//!   walked without a call-stack bound.
//!
//! Each of those is a bound a reader has to get exactly right, and none of them is visible in
//! what a walk *returns* — a walk missing one is a walk that works on every sound filesystem
//! and runs without end on a crafted one. So they are stated here, once, and a family
//! supplies only what it genuinely decides.
//!
//! # One path, one name
//!
//! A walk yields each path once. A directory that lists one name twice is a tree in which a
//! lookup reaches one entry and a listing shows two, and a consumer writing both writes the
//! second through the first: a symbolic link, then a directory of that name, then a file
//! below it, is a file written wherever the link points. So the walk yields the entry the
//! directory lists first and passes over the rest, and the family judges each repeat under
//! its read policy, as it judges a directory reached twice.
//!
//! # A name that leads nowhere
//!
//! A directory can list a name whose inode the filesystem does not hold, or holds in a record
//! that does not read. A strict read refuses the tree for it. A lenient one passes the name
//! over and goes on, so one name that leads nowhere costs that name and not every name the walk
//! has still to reach. The family resolving the name judges it, as it judges a repeat, and
//! tells the walk by resolving it to nothing.

use std::collections::HashSet;
use std::hash::Hash;
use std::rc::Rc;

use crate::finding::PassedDeviations;
use crate::part::TreePart;
use crate::policy::MAX_PATH;

/// What a depth-first walk needs of a filesystem's reader.
pub(crate) trait Walk {
    /// What a family keeps beside a name on the frontier: the least it needs to visit the
    /// name later.
    ///
    /// A family that can re-read a node cheaply keeps a locator here rather than the node
    /// itself, since the frontier holds every name reached and not yet visited.
    type Keep;

    /// What a visitor is handed: the resolved name.
    type Entry;

    /// What identifies a directory for the cycle check — an inode number, a first cluster.
    type Key: Eq + Hash;

    /// The family's own failure.
    type Error;

    /// The most names this walk may yield: the caller's bound and the filesystem's own
    /// storage ceiling, whichever is lower.
    fn cap(&mut self) -> usize;

    /// The frontier the root's children make, and the keys already occupied — the root's
    /// own, so a tree that points back at it does not descend twice.
    ///
    /// The root has no name, so a walk seeds from its children rather than from it.
    fn seed(&mut self) -> Result<Seed<Self>, Self::Error>;

    /// Resolve a name off the frontier into the entry a visitor receives, or [`None`] for a
    /// name the reader's policy passes over because it leads nowhere: the walk yields nothing
    /// for it and goes on.
    fn resolve(
        &mut self,
        pending: Unjoined<Self::Keep>,
    ) -> Result<Option<Self::Entry>, Self::Error>;

    /// The key to descend under, or `None` for an entry that is not a directory with
    /// storage to descend into.
    fn descend_key(&self, entry: &Self::Entry) -> Option<Self::Key>;

    /// The names below `entry`, in reverse name order so a stack pops them in order.
    fn children(&mut self, entry: &Self::Entry) -> Result<Vec<Unjoined<Self::Keep>>, Self::Error>;

    /// Judge `entry`, a directory whose identity the walk has already reached: a cycle, or a
    /// second name for one directory. The walk does not descend into it again whatever this
    /// answers; the answer is whether the reader's policy refuses the tree for it.
    fn repeated(&mut self, entry: &Self::Entry) -> Result<(), Self::Error>;

    /// Judge `pending`, a name its directory lists after an entry of the same name. The walk
    /// yields the first entry and passes this one over whatever this answers; the answer is
    /// whether the reader's policy refuses the tree for it.
    fn repeated_name(&mut self, pending: &Unjoined<Self::Keep>) -> Result<(), Self::Error>;

    /// The failure this family reports for a walk past `limit` names.
    fn too_large(limit: usize) -> Self::Error;

    /// The account of the deviations this reader's reads go past, where it keeps one.
    ///
    /// The walk marks in it where reaching each entry begins, so what the reads that resolve,
    /// list and classify an entry go past is put on that entry by whoever is handed it.
    fn account(&mut self) -> Option<&mut PassedDeviations> {
        None
    }
}

/// What a walk starts from: the root's children, and the keys already occupied.
pub(crate) type Seed<W> = (Vec<Unjoined<<W as Walk>::Keep>>, Vec<<W as Walk>::Key>);

/// A name on a walk's frontier, beside the path of the directory that lists it.
///
/// A directory's path is held once, shared by every name the directory lists, and a name is
/// joined to it when it comes off the frontier. So a pending name costs its own bytes and what
/// its family keeps, however deep its directory is: a frontier holding each name's whole path
/// costs the names a directory lists times the directory's path, which a deep directory of
/// many names makes many times the image that describes it.
pub(crate) struct Unjoined<T> {
    parent: Rc<[u8]>,
    name: Vec<u8>,
    keep: T,
}

impl<T> Unjoined<T> {
    /// `name` below the directory at `parent`, or, where the path the two make is longer than
    /// [`MAX_PATH`], that path.
    ///
    /// The path is measured where the name is listed and built where it is visited, so a walk
    /// refuses a path past the bound at the directory listing it.
    pub(crate) fn below(parent: &Rc<[u8]>, name: Vec<u8>, keep: T) -> Result<Self, Vec<u8>> {
        if parent.len() + 1 + name.len() > MAX_PATH {
            return Err(join(parent, &name));
        }
        Ok(Self {
            parent: Rc::clone(parent),
            name,
            keep,
        })
    }

    /// `name` below the directory a scan calls `parent`, named by a [`label`], which no depth
    /// stops.
    #[cfg(any(feature = "fat", feature = "exfat", feature = "apfs"))]
    pub(crate) fn labelled(parent: &Rc<[u8]>, name: Vec<u8>, keep: T) -> Self {
        Self {
            parent: Rc::clone(parent),
            name,
            keep,
        }
    }

    /// The root of a scan, which no directory lists: its label is empty, and the names below
    /// it are labelled from there.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn root(keep: T) -> Self {
        Self {
            parent: Rc::from(&[][..]),
            name: Vec::new(),
            keep,
        }
    }

    /// The name, as its directory lists it.
    pub(crate) fn name(&self) -> &[u8] {
        &self.name
    }

    /// What the family kept to visit the name.
    #[cfg(any(test, feature = "ext", feature = "btrfs", feature = "apfs"))]
    pub(crate) fn keep(&self) -> &T {
        &self.keep
    }

    /// The name's path, or a scan's label for it.
    ///
    /// One join serves both: a label is the path itself wherever the path is within
    /// [`MAX_PATH`], and [`below`](Self::below) holds every walk's path within it.
    pub(crate) fn joined(&self) -> Vec<u8> {
        if self.name.is_empty() {
            self.parent.to_vec()
        } else {
            label(&self.parent, &self.name)
        }
    }

    /// The name's [joined](Self::joined) path or label, and what the family kept.
    pub(crate) fn into_joined(self) -> (Vec<u8>, T) {
        (self.joined(), self.keep)
    }
}

/// `prefix`, a separator, and `name`.
fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(prefix.len() + 1 + name.len());
    path.extend_from_slice(prefix);
    path.push(b'/');
    path.extend_from_slice(name);
    path
}

/// Walk every name below the root, calling `visit` for each in depth-first order with a
/// parent before its children and siblings in name order.
///
/// The visitor is handed the reader back, so it can stat, read, and resolve while the walk is
/// in progress and nothing has to be gathered up front. Its error type is its own, and the
/// walk's failures convert into it — so a consumer's own failure and the filesystem's each
/// reach the caller as themselves.
///
/// Where the reader keeps an [account](Walk::account) of the deviations its reads go past, the
/// walk marks in it where it begins to reach each name, before resolving it. What the reads
/// after the mark go past, until the visitor is handed the entry, is what resolving, listing
/// and classifying that entry met.
///
/// Where `part` is named the walk is over the names whose paths it takes in. A name left out is
/// dropped as its directory is listed: it is not resolved, nothing below it is read, no policy
/// judges it, and it does not count against the cap.
///
/// # Errors
///
/// Whatever `visit` returns, and the family's own errors converted into it.
pub(crate) fn drive<W, E>(
    walk: &mut W,
    part: Option<&TreePart>,
    mut visit: impl FnMut(&mut W, W::Entry) -> Result<(), E>,
) -> Result<(), E>
where
    W: Walk,
    E: From<W::Error>,
{
    let keep = |batch: &mut Vec<Unjoined<W::Keep>>| {
        if let Some(part) = part {
            batch.retain(|pending| part.takes(&pending.joined()));
        }
    };
    let cap = walk.cap();
    let mut seen = 0usize;

    // Track the directories descended into: a well-formed tree reaches each exactly once, so
    // declining to re-descend a repeat bounds the walk against a cycle or a second name for
    // a directory rather than fanning out, and the family says whether the repeat is fatal.
    let mut visited: HashSet<W::Key> = HashSet::new();
    let (mut stack, seeded) = walk.seed().map_err(E::from)?;
    visited.extend(seeded);
    keep(&mut stack);
    distinct(walk, &mut stack).map_err(E::from)?;

    // The root's own children are the first frontier, and answer to the bound below like
    // every later one.
    if stack.len() > cap {
        return Err(E::from(W::too_large(cap)));
    }

    while let Some(pending) = stack.pop() {
        if seen >= cap {
            return Err(E::from(W::too_large(cap)));
        }
        seen += 1;
        if let Some(account) = walk.account() {
            account.reach();
        }
        let Some(entry) = walk.resolve(pending).map_err(E::from)? else {
            continue;
        };
        // Descend into a subdirectory only the first time its identity is reached; a repeat
        // is a cycle or a second name for one directory, so re-descending would not
        // terminate, and the family judges it rather than this passing it over unasked.
        if let Some(key) = walk.descend_key(&entry) {
            if visited.insert(key) {
                let mut children = walk.children(&entry).map_err(E::from)?;
                keep(&mut children);
                distinct(walk, &mut children).map_err(E::from)?;
                // The cap bounds the names *pushed*, not only the names popped — see the
                // module documentation for why the difference matters.
                if seen
                    .saturating_add(stack.len())
                    .saturating_add(children.len())
                    > cap
                {
                    return Err(E::from(W::too_large(cap)));
                }
                stack.extend(children);
            } else {
                walk.repeated(&entry).map_err(E::from)?;
            }
        }
        visit(walk, entry)?;
    }
    Ok(())
}

/// Pass over each name of `batch`, one directory's listing, that an entry earlier in the
/// listing already holds, once the family has judged it.
///
/// `batch` is in reverse listing order, as a stack takes it, so the entry kept of each name is
/// the one the directory lists first.
fn distinct<W: Walk>(walk: &mut W, batch: &mut Vec<Unjoined<W::Keep>>) -> Result<(), W::Error> {
    let mut repeats = Vec::new();
    {
        let mut held = HashSet::with_capacity(batch.len());
        for (at, pending) in batch.iter().enumerate().rev() {
            if !held.insert(pending.name()) {
                repeats.push(at);
            }
        }
    }
    if repeats.is_empty() {
        return Ok(());
    }
    for &at in &repeats {
        walk.repeated_name(&batch[at])?;
    }
    // `repeats` descends, so it is taken from its end to meet the indices in order.
    let mut index = 0;
    batch.retain(|_| {
        let repeat = repeats.last() == Some(&index);
        if repeat {
            repeats.pop();
        }
        index += 1;
        !repeat
    });
    Ok(())
}

/// What marks a scan's label as the end of a path rather than the whole of one.
const ELIDED: &[u8] = "\u{2026}".as_bytes();

/// What a finding ends on where names of a directory may be missing from what a read gives.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) const NAMES_MISSING: &str = ", so files may be missing from this directory";

/// What a finding ends on where a walk leaves a name out because the block that holds its inode
/// does not read. `below` says that the name is a directory's.
#[cfg(any(feature = "btrfs", feature = "apfs"))]
pub(crate) const fn name_left_out(below: bool) -> &'static str {
    if below {
        "the inode the name leads to is in it, and the name is left out with all that is below it"
    } else {
        "the inode the name leads to is in it, and the name is left out"
    }
}

/// `detail`, led by the path of the directory it is said of, as a walk has it: empty for the
/// root.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn said_of(path: &[u8], detail: &str) -> String {
    let path = if path.is_empty() { b"/" } else { path };
    format!("{}: {detail}", crate::escape::printable(path))
}

/// What a read of the slots of a FAT or exFAT directory hands on, in the order it meets it: `S`
/// is the family's slot, and `L` its place in a volume.
#[cfg(any(feature = "fat", feature = "exfat"))]
pub(crate) enum Step<S, L> {
    /// One slot.
    Slot(S),
    /// Listed bytes that the steps after it rest on.
    Listed(Rests<L>),
}

#[cfg(any(feature = "fat", feature = "exfat"))]
impl<S, L> Step<S, L> {
    /// This step with its slot, where it is one, as `slot` makes it.
    pub(crate) fn map<T>(self, slot: impl FnOnce(S) -> T) -> Step<T, L> {
        match self {
            Self::Slot(raw) => Step::Slot(slot(raw)),
            Self::Listed(rests) => Step::Listed(rests),
        }
    }
}

/// Something the listing of a directory rests on, which was read from bytes the reader was told
/// are bad.
#[cfg(any(feature = "fat", feature = "exfat"))]
pub(crate) struct Rests<L> {
    /// What it is, in words.
    pub(crate) what: &'static str,
    /// The listed bytes, of which there are some.
    pub(crate) met: Vec<crate::BadRange>,
    /// Where it is.
    pub(crate) at: L,
    /// Whether the same was said of this directory already, for an earlier part of it.
    pub(crate) again: bool,
}

/// How many bytes of `storage`, a part of a directory's, a listing rests on, and whether the
/// directory ends there. A slot whose first byte is zero ends a directory in both formats, and of
/// that slot the one byte is what says so.
///
/// A zero that `listed` says is in listed bytes ends nothing. An imager leaves zeros where a
/// sector did not read, so it may stand where names were, and the names after it are still the
/// directory's. The slot it begins holds no entry, and [`mark_is_lost`] says which those are.
#[cfg(any(feature = "fat", feature = "exfat"))]
pub(crate) fn rests_on(storage: &[u8], listed: impl Fn(usize) -> bool) -> (usize, bool) {
    let slots = storage.as_chunks::<SLOT>().0.iter().enumerate();
    let mut marks = slots.filter(|(_, slot)| slot[0] == 0);
    match marks.find(|&(index, _)| !listed(index * SLOT)) {
        Some((mark, _)) => (mark * SLOT + 1, true),
        None => (storage.len(), false),
    }
}

/// Whether slot `index` of a part of a directory, which begins with `first`, has an end mark that
/// ends nothing, where a listing rests on `held` bytes of the part as [`rests_on`] counts them:
/// every zero before the one that ends the directory is one.
#[cfg(any(feature = "fat", feature = "exfat"))]
pub(crate) const fn mark_is_lost(index: usize, first: u8, held: usize) -> bool {
    first == 0 && index * SLOT + 1 < held
}

/// The bytes of one slot of a directory, in both formats.
#[cfg(any(feature = "fat", feature = "exfat"))]
const SLOT: usize = 32;

/// What a scan calls `name` below `prefix`, which is the scan's own name for the directory
/// holding it: the absolute path while that is at most [`MAX_PATH`] bytes, and past it an
/// ellipsis and the path's last components, ending at `name`.
///
/// A scan reports what it finds by where it found it, and reads a tree however deep it nests:
/// a tree whose paths outgrow the ones a walk hands out is one every format here holds, and
/// one this crate's writers write. So a scan carries a label where a walk carries a path. A
/// label is at most [`MAX_PATH`] bytes, so what one costs stays the same however deep the
/// tree goes, where a path's cost grows with its depth and a deep tree's paths cost the scan
/// their sum.
pub(crate) fn label(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let label = join(prefix, name);
    if label.len() <= MAX_PATH {
        return label;
    }
    // The last bytes the bound leaves room for beside the ellipsis, from the first separator
    // among them, so an elided label begins at a component as a path does.
    let tail = &label[label.len() - (MAX_PATH - ELIDED.len())..];
    let from = tail.iter().position(|&b| b == b'/').unwrap_or(0);
    let mut elided = Vec::with_capacity(ELIDED.len() + tail.len() - from);
    elided.extend_from_slice(ELIDED);
    elided.extend_from_slice(&tail[from..]);
    elided
}

/// The frontier the names `entries` make below `path`: each beside it, with what the family
/// keeps to visit it later, in reverse order so a stack pops them in the order the directory
/// stores them.
///
/// A name no directory can hold stops the walk here rather than becoming a path, as `hostile`
/// says: a name carrying a separator would traverse out of its own directory in every path
/// built from it, which is what an extraction would then write. A path past the longest one
/// this crate builds is `too_long`, given the path as far as it went.
#[cfg(any(feature = "btrfs", feature = "apfs"))]
pub(crate) fn frontier<T, E>(
    path: &Rc<[u8]>,
    entries: impl IntoIterator<Item = (Vec<u8>, T)>,
    hostile: impl Fn(Vec<u8>) -> E,
    too_long: impl Fn(Vec<u8>) -> E,
) -> Result<Vec<Unjoined<T>>, E> {
    frontier_by(entries, hostile, |name, keep| {
        Unjoined::below(path, name, keep).map_err(&too_long)
    })
}

/// The frontier a scan makes of the names `entries` below the directory it calls `prefix`:
/// [`frontier`]'s, with each name to be [labelled](label) rather than given a path, so no
/// depth stops it.
#[cfg(feature = "apfs")]
pub(crate) fn labelled_frontier<T, E>(
    prefix: &Rc<[u8]>,
    entries: impl IntoIterator<Item = (Vec<u8>, T)>,
    hostile: impl Fn(Vec<u8>) -> E,
) -> Result<Vec<Unjoined<T>>, E> {
    frontier_by(entries, hostile, |name, keep| {
        Ok(Unjoined::labelled(prefix, name, keep))
    })
}

/// The frontier `entries` make, each name placed by `place`, refusing a name no directory can
/// hold.
#[cfg(any(feature = "btrfs", feature = "apfs"))]
fn frontier_by<T, E>(
    entries: impl IntoIterator<Item = (Vec<u8>, T)>,
    hostile: impl Fn(Vec<u8>) -> E,
    place: impl Fn(Vec<u8>, T) -> Result<Unjoined<T>, E>,
) -> Result<Vec<Unjoined<T>>, E> {
    let mut out = Vec::new();
    for (name, keep) in entries {
        if crate::path::is_hostile_component(&name) {
            return Err(hostile(name));
        }
        out.push(place(name, keep)?);
    }
    out.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::{Seed, Unjoined, Walk, drive};
    use crate::policy::MAX_PATH;

    /// A tree of named directories by number, with the root as 0, and a refusal to give for
    /// a repeat, or for a name numbering no directory, or not.
    struct Graph {
        children: Vec<Vec<(&'static str, u32)>>,
        refuse: bool,
        repeats: Vec<Vec<u8>>,
    }

    impl Walk for Graph {
        type Keep = u32;
        type Entry = (Vec<u8>, u32);
        type Key = u32;
        type Error = Vec<u8>;

        fn cap(&mut self) -> usize {
            100
        }

        fn seed(&mut self) -> Result<Seed<Self>, Vec<u8>> {
            let root = (Vec::new(), 0);
            Ok((self.children(&root)?, vec![0]))
        }

        fn resolve(&mut self, pending: Unjoined<u32>) -> Result<Option<(Vec<u8>, u32)>, Vec<u8>> {
            let (path, number) = pending.into_joined();
            if number as usize >= self.children.len() {
                if self.refuse {
                    return Err(path);
                }
                self.repeats.push(path);
                return Ok(None);
            }
            Ok(Some((path, number)))
        }

        fn descend_key(&self, entry: &(Vec<u8>, u32)) -> Option<u32> {
            Some(entry.1)
        }

        fn children(&mut self, entry: &(Vec<u8>, u32)) -> Result<Vec<Unjoined<u32>>, Vec<u8>> {
            let parent: Rc<[u8]> = Rc::from(entry.0.as_slice());
            Ok(self.children[entry.1 as usize]
                .iter()
                .rev()
                .map(|(name, number)| {
                    Unjoined::below(&parent, name.as_bytes().to_vec(), *number).expect("short")
                })
                .collect())
        }

        fn repeated(&mut self, entry: &(Vec<u8>, u32)) -> Result<(), Vec<u8>> {
            if self.refuse {
                return Err(entry.0.clone());
            }
            self.repeats.push(entry.0.clone());
            Ok(())
        }

        fn repeated_name(&mut self, pending: &Unjoined<u32>) -> Result<(), Vec<u8>> {
            let mut named = pending.name().to_vec();
            named.extend_from_slice(format!(" {}", pending.keep()).as_bytes());
            if self.refuse {
                return Err(named);
            }
            self.repeats.push(named);
            Ok(())
        }

        fn too_large(_: usize) -> Vec<u8> {
            b"too large".to_vec()
        }
    }

    /// Every entry a walk of `graph` yields, in order.
    fn walked(graph: &mut Graph) -> Result<Vec<(Vec<u8>, u32)>, Vec<u8>> {
        let mut seen = Vec::new();
        drive(
            graph,
            None,
            |_, entry: (Vec<u8>, u32)| -> Result<(), Vec<u8>> {
                seen.push(entry);
                Ok(())
            },
        )?;
        Ok(seen)
    }

    /// Walk the tree `children` make twice: a family passing over what it judges yields
    /// `paths` and judges `judged`, in order, and a family refusing it stops at the first.
    fn judged_once(children: &[Vec<(&'static str, u32)>], paths: &[&[u8]], judged: &[u8]) {
        let graph = |refuse| Graph {
            children: children.to_vec(),
            refuse,
            repeats: Vec::new(),
        };
        let mut lenient = graph(false);
        let seen = walked(&mut lenient).expect("a lenient walk goes on past it");
        let seen: Vec<_> = seen.into_iter().map(|(path, _)| path).collect();
        assert_eq!(seen, paths);
        assert_eq!(lenient.repeats, [judged]);
        assert_eq!(walked(&mut graph(true)), Err(judged.to_vec()));
    }

    #[test]
    fn a_directory_reached_again_is_judged_by_the_family_and_never_descended_twice() {
        // /a/b names the root: a cycle. A walk that passes it over yields every name once and
        // reports the repeat; one whose family refuses it stops there.
        let children = [vec![("a", 1)], vec![("b", 0)]];
        judged_once(&children, &[b"/a", b"/a/b"], b"/a/b");
    }

    #[test]
    fn a_name_listed_twice_is_yielded_once_as_the_first_entry_and_judged_by_the_family() {
        // The root lists `link` as directory 1 and then as directory 2, and directory 1 lists
        // `x` twice. A walk yields each path once, the entry listed first, and descends only
        // into what that entry names; the family is asked about each repeat, in the root and
        // below it.
        let graph = |refuse| Graph {
            children: vec![
                vec![("link", 1), ("link", 2), ("other", 3)],
                vec![("x", 4), ("x", 5)],
                vec![("below", 6)],
                vec![],
                vec![],
                vec![],
                vec![],
            ],
            refuse,
            repeats: Vec::new(),
        };
        let mut lenient = graph(false);
        let seen = walked(&mut lenient).expect("a lenient walk passes the repeats over");
        assert_eq!(
            seen,
            vec![
                (b"/link".to_vec(), 1),
                (b"/link/x".to_vec(), 4),
                (b"/other".to_vec(), 3),
            ]
        );
        assert_eq!(lenient.repeats, vec![b"link 2".to_vec(), b"x 5".to_vec()]);

        let mut strict = graph(true);
        assert_eq!(walked(&mut strict), Err(b"link 2".to_vec()));
    }

    #[test]
    fn a_name_that_leads_nowhere_is_judged_by_the_family_and_a_lenient_walk_goes_on() {
        // The root lists `gone`, which numbers no directory, between two that do. A walk whose
        // family passes it over yields the rest, below it as well as after it; one whose
        // family refuses it stops there.
        let children = [
            vec![("a", 1), ("gone", 9), ("z", 3)],
            vec![("b", 2)],
            vec![],
            vec![],
        ];
        judged_once(&children, &[b"/a", b"/a/b", b"/z"], b"/gone");
    }

    #[test]
    fn the_names_one_directory_lists_share_its_path_and_are_joined_when_visited() {
        let parent: Rc<[u8]> = Rc::from(&b"/etc"[..]);
        let names = ["hostname", "hosts", "passwd"]
            .map(|name| Unjoined::below(&parent, name.as_bytes().to_vec(), ()).expect("short"));
        // One copy of the directory's path, however many names it lists.
        assert_eq!(Rc::strong_count(&parent), 1 + names.len());
        assert!(names.iter().all(|n| Rc::ptr_eq(&n.parent, &parent)));
        let [first, ..] = names;
        assert_eq!(first.into_joined().0, b"/etc/hostname");
    }

    #[cfg(any(feature = "fat", feature = "exfat", feature = "apfs"))]
    #[test]
    fn a_label_is_the_path_to_the_bound_and_the_end_of_it_past_the_bound() {
        use super::{ELIDED, label};

        assert_eq!(label(b"", b"etc"), b"/etc");
        assert_eq!(label(b"/etc", b"hostname"), b"/etc/hostname");
        // A label at the bound is the path itself, as a walk's path at the bound is.
        let at = vec![b'a'; MAX_PATH - 1];
        assert_eq!(label(b"", &at).len(), MAX_PATH);
        assert!(!label(b"", &at).starts_with(ELIDED));

        // Fifty levels of a hundred-byte name, and each label below the bound: the label is
        // the path until the path passes it, and past it the path's last whole components.
        let name = [b'n'; 100];
        let mut path = Vec::new();
        let mut labelled = Vec::new();
        for _ in 0..50 {
            path.push(b'/');
            path.extend_from_slice(&name);
            labelled = label(&labelled, &name);
            assert!(labelled.len() <= MAX_PATH);
            if path.len() <= MAX_PATH {
                assert_eq!(labelled, path);
            } else {
                let rest = labelled.strip_prefix(ELIDED).expect("an elided label");
                assert_eq!(
                    rest.first(),
                    Some(&b'/'),
                    "an elided label begins at a component"
                );
                assert!(path.ends_with(rest));
                // As many components as there is room for: one more would not fit.
                assert!(rest.len() + 1 + name.len() > MAX_PATH - ELIDED.len());
            }
        }
        assert_eq!(path.len(), 50 * 101);
    }

    #[test]
    fn a_path_is_joined_with_one_separator_and_refused_past_the_bound_where_it_is_listed() {
        let root: Rc<[u8]> = Rc::from(&b""[..]);
        let etc: Rc<[u8]> = Rc::from(&b"/etc"[..]);
        let joined = |parent: &Rc<[u8]>, name: &[u8]| {
            Unjoined::below(parent, name.to_vec(), ()).map(|n| n.into_joined().0)
        };
        assert_eq!(joined(&root, b"etc").as_deref(), Ok(&b"/etc"[..]));
        assert_eq!(
            joined(&etc, b"hostname").as_deref(),
            Ok(&b"/etc/hostname"[..])
        );
        // The bound is on the whole path, and it is inclusive: a path exactly at the limit is
        // one a walk yields, and one byte past it is refused with the path it would make.
        let deep = vec![b'a'; MAX_PATH - 1];
        assert_eq!(joined(&root, &deep).map(|p| p.len()), Ok(MAX_PATH));
        assert_eq!(
            joined(&root, &vec![b'a'; MAX_PATH]).map_err(|p| p.len()),
            Err(MAX_PATH + 1)
        );
    }
}
